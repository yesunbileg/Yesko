# Yesko private modules: Blender, Messenger

`Blender`, `Messenger` хоёр нь тус бүр нэг компакт MCP tool. Эхний `tools/list` хариунд доторх schema-ууд орохгүй. Нэр, төлөвийг `list`-ээр, зөвхөн хэрэгтэй үйлдлийн schema-г `describe`-аар авна. Нийт **44 schema** (Blender 21, Messenger 23) ингэж lazy харагдана. Эдгээр хоёр горим backend асаахгүй.

| Горим | Оролт | Хариуны гол талбар |
|---|---|---|
| `list` | `mode`, сонголтоор `limit` (анхдагч 8, дээд 16), `offset` (0–65535, анхдагч 0) | `module`, `total`, `actions`, `nextOffset` |
| `describe` | `mode`, `action` | Үйлдлийн төлөв, `inputSchema`, заримд нь `callSchema` |
| `call` | `mode`, `action`, `arguments` (object) | MCP `content`, боломжтой бол `structuredContent`, `isError` |

Үйлдлийн төлөвт `name`, `summary`, `effect`, `supported`, `enabled`, `callable`, шаардлагатай бол `reason` байна. `supported` нь Yesko дэмждэг, `enabled` нь эзэмшигч тохируулсан, `callable` нь дуудлагыг бодлогоор зөвшөөрсөн гэсэн үг; backend ажиллаж буйг батлахгүй. `nextOffset: null` бол сүүлийн хуудас.

### Жишээ: жагсаах → schema харах → дуудах

Доорх нь `tools/call`-ийн **зохиомол ID-тай жишээ**, бодит чат шалгах заавар биш. `callable: true` үед л гурав дахь алхамд орно.

```jsonl
{"name":"Messenger","arguments":{"mode":"list","limit":8,"offset":0}}
{"name":"Messenger","arguments":{"mode":"describe","action":"message_status"}}
{"name":"Messenger","arguments":{"mode":"call","action":"message_status","arguments":{"message_id":"12345"}}}
```

### Messenger

23 үйлдлийн нэр lazy жагсаалтад бий. Эзэмшигч тусад нь зөвшөөрвөл ажиллах 11 унших үйлдэл:

- Төлөв: `connection_status`, `listener_health`, `sync_diagnostics`, `message_status`, `send_status`, `wait_delivery`.
- Хайх, унших: `list_chats`, `resolve_recipient`, `poll_inbox`, `read_messages`, `read_recipient_replies`.

Дараах 12 үйлдлийн schema-г харж болно, гэхдээ **дуудах боломжгүй**:

- `send_message`, `reply_message`, `react_message`.
- `download_captured_media`, `start_listener`, `stop_listener`, `recover_listener`.
- `health`, `history_status`, `read_archive_events`, `read_reactions`, `read_updates`.

`read_messages`-ийн эрх нь ганц thread-д хязгаарласан зөвшөөрөл биш: thread ID-гаар эзэмшигчийн account-д өмнө capture хийсэн өгөгдөлд хүрч болно. Энэ хүрээг зөвшөөрөхгүй бол идэвхжүүлэхгүй. Тохиргоонд нэмэх эсвэл `confirm: true` өгөх нь хаалттай үйлдлийг нээхгүй. `send_status` нь өмнөх илгээлтийн бүртгэл уншина; мессеж илгээхгүй, хүргэлт батлахгүй.

### Blender

21 үйлдлийн нэр lazy жагсаалтад бий. Дэмжигдэх 10 бүлгийн **яг зөвшөөрсөн хувилбарыг** `describe` → `callSchema`-аас шалгана.

- Унших: `scene` тойм, `inspect` нэг mesh, `measure` bounds/distance, `look` зөвшөөрсөн өнцөг эсвэл камерын зураг.
- Өөрчлөх: `object` энгийн primitive үүсгэх ба хязгаартай transform; `modifier` list/add (`BEVEL`, `SUBSURF`, `SOLIDIFY`); `mesh_edit` нормаль, triangulate, shading эсвэл merge.
- Мөн `material` list/set/assign, `uv` audit/smart/unwrap/pack, `animate` get/key. Бичих ангиллын бүлэгт dedicated session-ийн шаардлага хэвээр. Нэг материал олон объектод хуваалцсан бол түүнд хийсэн засвар түүнийг ашиглаж буй бусад объектод бас нөлөөлнө.

`assets`, `bake`, `batch`, `exec`, `file`, `nodes`, `render`, `session`, `set`, `stage`, `undo` нь харагдах ч хаалттай. Raw Python, дурын файл/зам, import/export, bulk edit, устгал зөвшөөрөхгүй.

### Хоёр тусдаа тохиргоо

| Суваг | Manifest байрлал | Файлын итгэлцүүр |
|---|---|---|
| Local | `YESKO_PRIVATE_MODULES_CONFIG`-аар зааж болно; заагаагүй бол `$HOME/.config/yesko/modules.json` | Эзэмшигчийн `0600` файл |
| Private Secure Tunnel | `/etc/yesko-secure-worker/modules.json` тогтмол | Root-owned, нууцгүй `0644`, `0444` эсвэл `0440` файл; замын бүх parent зөвхөн root-д бичигддэг |

Хоёул canonical абсолют зам, symlink биш, нэг холбоостой файл шаарддаг. Manifest эсвэл module байхгүй бол дуудлага хаалттай. Manifest бүрийн `modules.blender` / `modules.messenger`-ийн `actions` жагсаалт нь тусдаа. Тохиргоог үйлдэл бүрд дахин шалгана. Эрх цуцлахдаа тухайн нэрийг хасна; үлдэх нэргүй бол module entry-г хасна.

Энэ нь зөвхөн Local-д зориулсан **замуудыг солих жишээ**:

```json
{
  "modules": {
    "messenger": {
      "program": "/absolute/canonical/path/python3",
      "script": "/home/example/tools/messenger-direct-mcp/main.py",
      "cwd": "/home/example/tools/messenger-direct-mcp",
      "actions": ["message_status"]
    }
  }
}
```

Messenger-ийн `script` нь `cwd/main.py`, `program` нь canonical `python3*` executable. Secure горимд interpreter нь `/usr/bin` доторх root-owned ELF байна. Donor процессыг root биш эзэмшигчийн UID-аар, тусгаарласан орчноор ажиллуулна: эзэмшигчийн `HOME`, Blender-д шаардлагатай `XDG_RUNTIME_DIR`, тогтмол `PATH`/`LANG`. Secure Messenger `-B -s -S -E` ашиглана. Нууц утгыг manifest-д хийхгүй, дуудлагад дамжуулахгүй.

Blender-д `program`, `cwd`, `pid`, `pid_start_ticks`, `actions` шаардлагатай. Бичих бол `allow_dedicated_writes: true`, `dedicated_bootstrap` болон яг тэр script-ээр `--background --factory-startup --disable-autoexec` горимд асаасан тусдаа Blender хэрэгтэй. Бодит PID/start ticks тохирно. Энгийн идэвхтэй цонх руу автоматаар шилжихгүй, raw Python `--exec off`.

Дуудлагаар URL, executable, command эсвэл argv өгөхгүй. `list`/`describe` нь донор ажиллуулахгүй; `call` шаардлагатай үед л локал backend эхлүүлнэ. Listener, login, browser автоматаар асаахгүй. Далд fallback эсвэл тодорхойгүй үр дүнд автоматаар retry хийхгүй. Module аргумент, manifest тус бүр 16 KiB хүртэл; backend deadline 60 секунд, зэрэгцээ 4 хүртэл.

Каталогийн зорилтот хэмжээ: Local compact **14**, private Secure Tunnel compact **36**. Public Tailscale **34**, legacy private **13** хэвээр, эдгээр хоёр module-г бүртгэхгүй.

### Secure donor багц: операторын manifest

Энэ багц нь нэмж суулгах root ажил. Одоогоор суусан эсвэл бодит чат/scene шалгасан гэсэн үг биш. Үйлдлийг зөвшөөрсөн оператор л root-owned, symlink-гүй багц байрлуулна. Таталт, build, login, update автоматаар хийхгүй.

Messenger Direct MCP v1.2.0, pinned `8e278114274e7602e3f0377b6cad0b55696a7118`. Доорх бүх файл Git object ба шалгасан local artifact-д **яг таарсан**. Замын эхлэл: `/usr/local/lib/yesko-modules/messenger/`, `root:root`, хавтаснууд `0755`.

| Харьцангуй файл | Байт | SHA-256 | Горим |
|---|---:|---|---|
| `main.py` | 54563 | `895f28d87cfedc7a6d2357a6d3613c1893f9d52f8b5dbd88af2e6b410b747c03` | `0644` |
| `event_support.py` | 7241 | `6dded0a9dd650c50260ccd9658dcc506f4b653acde934fef843745cda29c9913` | `0644` |
| `media_support.py` | 4251 | `d9607ed66ef642fa64d043d50c288a27e23a7302d8ba3943a1a31b7dd193ef17` | `0644` |
| `recovery_support.py` | 2949 | `5c92590a6149c85c66fe9d034c099421b1b37209cd8c18333a2c4f1cc119d133` | `0644` |
| `archive_support.py` | 5197 | `f63e27b59535150abc57e2f085d049c052d10318598af214078ed40dd279997d` | `0644` |
| `ai_inbox.py` | 9074 | `80d99d2b6426a787b4a9aeafe6db9cdabb8c9f9972fc3f5e0e3a6cfdb8c61512` | `0644` |
| `persistent_sender.py` | 7738 | `0aa40c1d9c1f91824adff51a5cef7f7fe234a80d7caa01c45a14856e9ed0db00` | `0644` |
| `bin/meta` | 40319929 | `e7b65c2a66e6d63891f357e90343bec571ed3dfb020aaa6f93a17cdaefadc4d4` | `0755` |

Долоон Python файлд stdlib-аас өөр багц шаардахгүй. `bin/meta` бол шалгасан Linux x86-64 ELF; loader, `libc.so.6`, `libresolv.so.2` хэрэгтэй. `.git`, `__pycache__`, source build tree, account config, түлхүүр, чат, socket, listener state-ийг бүү багцал. Зөвшөөрөгдсөн унших үйлдэл нь шаардлагатай үед эзэмшигчийн өмнө бэлдсэн account/session-ийг ашиглана; алга бол автоматаар бэлдэхгүй.

Blender-ийн reviewed donor executable (`rust-blender-mcp`), түүнтэй таарсан локал `libbmcp_bridge.so`, шаардлагатай бол reviewed dedicated bootstrap-ийг `/usr/local/lib/yesko-modules/blender/`-т root-owned байлгана. Bridge-гүй үед ажиллуулахгүй; donor release fetch ашиглахгүй. Суулгахаас өмнө Secure bundle checker эдгээр **яг** review хийсэн файлыг хүлээн авдаг эсэхийг шалгана.

Оператор эхлээд manifest bytes/hash/owner/mode-ийг staged багц ба суулгасан зам дээр дахин шалгана. Буцаах бол тохирох manifest дахь үйлдлийн эрхийг цуцалж, шаардлагатай бол өмнөх батлагдсан багц/бодлогыг сэргээнэ. Эзэмшигчийн account, live listener, Blender цонх, файлыг энэ үйлдлээр өөрчлөхгүй.
