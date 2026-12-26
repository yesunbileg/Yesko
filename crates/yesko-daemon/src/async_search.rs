//! Background search for authenticated Yesko Web clients.
use crate::dispatch::{CallContext, ToolFailure};
use serde::Serialize;
use serde_json::Value;
use std::{
    fs, io,
    os::unix::fs::DirBuilderExt,
    path::{Component, PathBuf},
    sync::Arc,
};
use yesko_core::contract::mcp::{text_result, validate_tool};
use yesko_core::exec::search::{SearchError, SearchRequest, SearchStore};

pub(crate) const TOOLS: [(&str, &str, &str); 4] = [
    ("search_start", "Start streaming search", "Launch a background rg search by filename or content and return a search ID; use search_results for incremental pages."),
    ("search_results", "Read search results", "Read bounded, paginated matches from a running or completed search."),
    ("list_searches", "List retained searches", "List this desktop's retained searches within the current allowed directories, newest first. Returns only IDs, state and captured result counts. A legacy search with no observed outcome is unknown. An unreadable log has a null count. Use nextOffset even if the byte budget shortened the page. No search is started."),
    ("search_stop", "Stop background search", "Cancel the named background search; earlier search results are preserved."),
];

pub(crate) const CONFINED_SEARCH_DESCRIPTION: &str =
    "Launch a bounded private search of authorized files. Include globs support *, ** and ?. Use search_results for pages.";

pub(crate) struct AsyncSearch {
    pub(crate) root: PathBuf,
    pub(crate) state: PathBuf,
    pub(crate) worker: PathBuf,
    pub(crate) fixed_directories: Option<Arc<Vec<PathBuf>>>,
}

impl AsyncSearch {
    pub(crate) fn call(
        &self,
        name: &str,
        args: &Value,
        ctx: &CallContext,
    ) -> Result<Value, ToolFailure> {
        if ctx.is_cancelled() {
            return Err(ToolFailure::Backend);
        }
        let args = validate_tool(name, args).map_err(|_| ToolFailure::InvalidArguments)?;
        // The original bridge rejects NUL before invoking a workflow.
        if ["directory", "pattern", "fileGlob"]
            .iter()
            .filter_map(|key| args[key].as_str())
            .any(|text| text.contains('\0'))
        {
            return Err(ToolFailure::External("invalid tool arguments"));
        }
        let store = self.store().map_err(workflow_error)?;
        let id = args["id"].as_str().unwrap_or_default();
        // JSON.parse/Zod accept integral JSON numbers such as 1.0. Bounds and
        // integrality have already been checked by the Web schema.
        let offset = args["offset"].as_f64().unwrap_or_default() as usize;
        let limit = args["limit"].as_f64().unwrap_or_default() as usize;
        if ctx.is_cancelled() {
            return Err(ToolFailure::Backend);
        }
        let result = match name {
            "search_start" => {
                let request: SearchRequest =
                    serde_json::from_value(args).map_err(|_| ToolFailure::InvalidArguments)?;
                payload(store.search_start(request))
            }
            "search_results" => payload(store.search_results(id, offset, limit)),
            "list_searches" => payload(store.list_searches(limit, offset)),
            "search_stop" => payload(store.search_stop(id)),
            _ => return Err(ToolFailure::InvalidArguments),
        };
        if ctx.is_cancelled() && matches!(name, "search_start" | "search_stop") {
            return Err(ToolFailure::PossiblyCompleted);
        }
        result
    }

    fn store(&self) -> io::Result<SearchStore> {
        if !self.state.is_absolute()
            || self
                .state
                .components()
                .any(|part| part == Component::ParentDir)
            || (self.state.starts_with(&self.root)
                && !yesko_core::exec::workspace_policy::state_can_be_inside_root(
                    &self.root,
                    &self.state,
                ))
            || self.root.starts_with(&self.state)
        {
            return Err(io::Error::other(
                "search state and workspace must be disjoint",
            ));
        }
        // Create parents lazily. Reject symlink aliases of the state path
        // before creating anything, including when the leaf doesn't exist.
        let parent = self
            .state
            .parent()
            .ok_or_else(|| io::Error::other("missing state parent"))?;
        for ancestor in self.state.ancestors() {
            match ancestor.canonicalize() {
                Ok(canonical) if canonical == ancestor => break,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                _ => return Err(io::Error::other("search state path must be canonical")),
            }
        }
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(parent)?;
        let store = SearchStore::new(
            &self.root,
            self.fixed_directories
                .as_deref()
                .cloned()
                .unwrap_or_else(|| vec![self.root.clone()]),
            &self.state,
            self.worker.clone(),
            yesko_core::exec::search::system_ripgrep(),
        )?;
        if self.fixed_directories.is_some() {
            store.with_confined_workspace()
        } else {
            Ok(store.with_policy_file(yesko_core::exec::workspace_policy::configured_path()))
        }
    }
}

fn workflow_error(error: io::Error) -> ToolFailure {
    let message = error
        .get_ref()
        .and_then(|error| error.downcast_ref::<SearchError>())
        .map_or("local tool operation failed", |error| error.0);
    ToolFailure::External(message)
}

fn payload(result: io::Result<impl Serialize>) -> Result<Value, ToolFailure> {
    let value = result.map_err(workflow_error)?;
    let text = serde_json::to_string(&value).map_err(|_| ToolFailure::Backend)?;
    Ok(text_result(&text))
}
