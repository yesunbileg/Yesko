use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Off,
    Automatic,
    Guarantee,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError(pub &'static str);
impl Mode {
    pub fn parse(raw: &str) -> Result<Self, PolicyError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" | "automatic" => Ok(Self::Automatic),
            "0" | "off" | "false" | "no" => Ok(Self::Off),
            "1" | "on" | "true" | "yes" | "always" => Ok(Self::Guarantee),
            _ => Err(PolicyError("malformed OMNIMCP_BACKGROUND")),
        }
    }
    pub fn decide(self, active: bool, explicit: Option<bool>) -> Result<bool, PolicyError> {
        if self == Self::Guarantee {
            if explicit == Some(false) {
                return Err(PolicyError("foreground forbidden"));
            }
            return Ok(true);
        }
        Ok(explicit.unwrap_or(self == Self::Automatic && !active))
    }
    pub fn require_workspace(self, selector: &str, owned: &[String]) -> Result<(), PolicyError> {
        if self == Self::Guarantee && !owned.iter().any(|s| s == selector.trim()) {
            return Err(PolicyError("workspace outside agent range"));
        }
        Ok(())
    }
}
fn positive_id(raw: &str) -> Option<i32> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<i32>().ok().filter(|n| *n > 0)
}
pub fn selectors(raw: &str) -> Result<Vec<String>, PolicyError> {
    let invalid = PolicyError("malformed OMNIMCP_AGENT_WORKSPACES");
    let mut out = Vec::new();
    for part in raw.split(',').map(str::trim) {
        if let Some(name) = part.strip_prefix("name:") {
            if name.is_empty() {
                return Err(invalid);
            }
            out.push(part.into());
        } else if let Some((lo, hi)) = part.split_once('-') {
            let a = positive_id(lo).ok_or_else(|| invalid.clone())?;
            let b = positive_id(hi).ok_or_else(|| invalid.clone())?;
            if a.abs_diff(b) >= 1000 {
                return Err(invalid);
            }
            if a <= b {
                out.extend((a..=b).map(|n| n.to_string()));
            } else {
                out.extend((b..=a).rev().map(|n| n.to_string()));
            }
        } else {
            out.push(
                positive_id(part)
                    .ok_or_else(|| invalid.clone())?
                    .to_string(),
            );
        }
        if out.len() > 1000 {
            return Err(invalid);
        }
    }
    if out.is_empty() {
        Err(invalid)
    } else {
        Ok(out)
    }
}
pub fn fill(raw: &str) -> Result<usize, PolicyError> {
    let raw = raw.trim();
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PolicyError("invalid OMNIMCP_AGENT_FILL"));
    }
    raw.parse::<usize>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or(PolicyError("invalid OMNIMCP_AGENT_FILL"))
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workspace {
    pub id: i32,
    pub name: String,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    pub workspace: Workspace,
    pub address: String,
    pub tags: Vec<String>,
}
pub fn matches(selector: &str, ws: &Workspace) -> bool {
    if let Some(name) = selector.strip_prefix("name:") {
        return ws.name == name;
    }
    positive_id(selector).is_some_and(|id| ws.id == id || ws.name == selector)
}
pub fn next_workspace(
    selectors: &[String],
    fill: usize,
    clients: &[Client],
    owned: &HashSet<String>,
    shown: &[Workspace],
    allowed: impl Fn(&str) -> bool,
) -> Result<String, PolicyError> {
    if fill == 0 {
        return Err(PolicyError("invalid fill"));
    }
    let mut best: Option<(&String, usize)> = None;
    for s in selectors {
        if !allowed(s) || shown.iter().any(|ws| matches(s, ws)) {
            continue;
        }
        let here: Vec<_> = clients
            .iter()
            .filter(|c| matches(s, &c.workspace))
            .collect();
        if here.iter().any(|c| {
            !owned.contains(&c.address)
                && !c
                    .tags
                    .iter()
                    .any(|t| t.trim_end_matches('*') == "omnimcp-owned")
        }) {
            continue;
        }
        let n = here.len();
        if n < fill {
            return Ok(s.clone());
        }
        if best.as_ref().map_or(true, |(_, previous)| n < *previous) {
            best = Some((s, n));
        }
    }
    best.map(|(s, _)| s.clone())
        .ok_or(PolicyError("no safe agent workspace"))
}
