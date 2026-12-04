//! The MCP server, stdio only: a mailbox is not something to serve off this
//! machine. Four tools, all reads of the local index, annotated so: a client
//! that sees no annotations must treat a tool as destructive.

use anyhow::Result;
use rmcp::handler::server::{router::tool::ToolRouter, wrapper::Parameters};
use rmcp::model::{CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig};
use rmcp::{ErrorData, ServerHandler, ServiceExt, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, de::Error};
use serde_json::{Value, json};

use crate::store::Store;

const INSTRUCTIONS: &str = "solomail searches the user's Gmail boxes in a local index, offline \
(synced by `solomail sync`). mail_search takes words plus Gmail operators (from: label: \
is:unread after: newer_than: account:) and returns Gmail message ids; with thread_id it reads a \
whole thread. mail_people lists correspondents; mail_graph a person's contacts, first contact, \
or the chain of people between two; mail_inbox what matters now and a plan for the rest. All \
read-only: archiving, trash and unsubscribing are `solomail` commands the user confirms (--yes).";

/// Clients send numbers as strings at times, and an empty string for "no filter".
fn count<'de, D: Deserializer<'de>>(d: D) -> Result<usize, D::Error> {
    match Value::deserialize(d)? {
        Value::Number(n) => n
            .as_u64()
            .map(|n| n as usize)
            .ok_or_else(|| D::Error::custom("not a count")),
        Value::String(s) => s.trim().parse().map_err(D::Error::custom),
        _ => Err(D::Error::custom("expected a number")),
    }
}

fn filter<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(Option::<String>::deserialize(d)?.filter(|s| !s.trim().is_empty()))
}

fn ten() -> usize {
    10
}
fn thirty() -> usize {
    30
}

#[derive(Deserialize, JsonSchema)]
pub struct SearchArgs {
    /// Words plus Gmail operators: from: to: label: in: is: has:attachment after:YYYY-MM-DD
    /// before: newer_than:7d older_than: account: (e.g. "invoice from:acme newer_than:30d")
    #[serde(default)]
    pub query: String,
    /// Only this mailbox (an account name from `solomail status`)
    #[serde(default, deserialize_with = "filter")]
    pub account: Option<String>,
    /// A thread id or message id from a result: read that whole thread, bodies included,
    /// instead of searching
    #[serde(default, deserialize_with = "filter")]
    pub thread_id: Option<String>,
    /// Number of results (default 10)
    #[serde(default = "ten", deserialize_with = "count")]
    pub n_results: usize,
}

#[derive(Deserialize, JsonSchema)]
pub struct PeopleArgs {
    /// Part of a name or address, e.g. "acme.com"
    #[serde(default, deserialize_with = "filter")]
    pub filter: Option<String>,
    /// Only this mailbox
    #[serde(default, deserialize_with = "filter")]
    pub account: Option<String>,
    /// Number of people (default 30)
    #[serde(default = "thirty", deserialize_with = "count")]
    pub n_results: usize,
}

#[derive(Deserialize, JsonSchema)]
pub struct GraphArgs {
    /// A person: an address, part of one, or part of a name
    pub person: String,
    /// Optional second person: the shortest chain of people from `person` to them
    #[serde(default, deserialize_with = "filter")]
    pub path_to: Option<String>,
    /// Number of contacts to list (default 20)
    #[serde(default = "twenty", deserialize_with = "count")]
    pub n_results: usize,
}

fn twenty() -> usize {
    20
}
fn three() -> usize {
    3
}

#[derive(Deserialize, JsonSchema)]
pub struct InboxArgs {
    /// How many days back count as new (default 3)
    #[serde(default = "three", deserialize_with = "count")]
    pub days: usize,
}

/// mail_graph's work: a person's contacts and how they came in, or a chain.
pub fn graph(person: &str, path_to: Option<&str>, n: usize) -> Result<Value> {
    let mut store = Store::open(&crate::db_path())?;
    crate::graph::refresh(&mut store)?;
    let (email, name) = crate::graph::resolve(&store.db, person)?;
    if let Some(to) = path_to {
        let (to, _) = crate::graph::resolve(&store.db, to)?;
        return crate::graph::path(&store.db, Some(&email), &to, 4);
    }
    Ok(json!({
        "email": email, "name": name,
        "contacts": crate::graph::neighbors(&store.db, &email, n)?,
        "first_contact": crate::graph::intro(&store.db, &email)?,
    }))
}

/// mail_inbox's work: what matters now among the last `days`, and a plan for the rest.
/// Refreshes the derived people graph first, a cache in the index, never the mailbox.
pub fn inbox(days: usize) -> Result<Value> {
    let mut store = Store::open(&crate::db_path())?;
    crate::graph::refresh(&mut store)?;
    crate::inbox::view(
        &store.db,
        days as i64,
        chrono::Utc::now().timestamp_millis(),
    )
}

/// mail_people's work: correspondents, filtered by part of a name or address.
pub fn people(filter: Option<&str>, account: Option<&str>, n: usize) -> Result<Value> {
    Store::open(&crate::db_path())?
        .people(account, filter, n)
        .map(Value::Array)
}

#[derive(Clone)]
pub struct Server {
    tool_router: ToolRouter<Self>,
}

fn answer(tool: &str, out: Result<Value>) -> CallToolResult {
    match out {
        Ok(Value::Array(items)) => {
            let mut r = CallToolResult::success(
                items
                    .iter()
                    .map(|v| ContentBlock::text(v.to_string()))
                    .collect(),
            );
            r.structured_content = Some(json!({"result": items}));
            r
        }
        Ok(v) => CallToolResult::success(vec![ContentBlock::text(v.to_string())]),
        Err(e) => CallToolResult::error(vec![ContentBlock::text(format!(
            "Error executing tool {tool}: {e:#}"
        ))]),
    }
}

/// mail_search's work, outside the server so another MCP server (solograph)
/// can offer the same tool.
pub fn search(
    query: &str,
    account: Option<&str>,
    thread_id: Option<&str>,
    n: usize,
) -> Result<Value> {
    let path = crate::db_path();
    if let Some(id) = thread_id {
        return Store::open(&path)?.thread(id, account);
    }
    if query.trim().is_empty() {
        anyhow::bail!("mail_search needs a query or a thread_id");
    }
    crate::search_at(&path, query, account, n).map(Value::Array)
}

#[tool_router]
impl Server {
    pub fn new() -> Self {
        Self {
            tool_router: Self::tool_router(),
        }
    }

    #[tool(
        annotations(read_only_hint = true, open_world_hint = false),
        description = "Search the user's Gmail boxes: a local index, offline, synced by `solomail sync`.\n\nWords plus Gmail's operators (from: to: label: in: is:unread has:attachment\nafter:YYYY-MM-DD before: newer_than:7d account:). Words are BM25 over Russian and English\nstems, every word first, any word if that finds nothing; operators alone list the newest.\nEach hit has the Gmail message `id`, `thread_id`, account, date, from, subject, labels and a\nsnippet. With `thread_id` (a thread or message id): the whole thread, bodies included.\nRead-only: to label, archive or reply, pass the ids to a tool that writes (gws batchModify)."
    )]
    async fn mail_search(
        &self,
        Parameters(a): Parameters<SearchArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = tokio::task::spawn_blocking(move || {
            search(
                &a.query,
                a.account.as_deref(),
                a.thread_id.as_deref(),
                a.n_results,
            )
        })
        .await
        .unwrap_or_else(|e| Err(anyhow::anyhow!("mail_search panicked: {e}")));
        Ok(answer("mail_search", out))
    }

    #[tool(
        annotations(read_only_hint = true, open_world_hint = false),
        description = "The people graph of the user's mail: for a person (address, part of one, or a name), whom they correspond with (messages each way, first and last date) and their first contact (the first message they appear in, who wrote it, who was copied: usually the introduction). With `path_to`: the shortest chain of people between the two, each hop with the message that links it. Local, read-only."
    )]
    async fn mail_graph(
        &self,
        Parameters(a): Parameters<GraphArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = tokio::task::spawn_blocking(move || {
            graph(&a.person, a.path_to.as_deref(), a.n_results)
        })
        .await
        .unwrap_or_else(|e| Err(anyhow::anyhow!("mail_graph panicked: {e}")));
        Ok(answer("mail_graph", out))
    }

    #[tool(
        annotations(read_only_hint = true, open_world_hint = false),
        description = "What matters in the user's inbox now, and a plan for the rest: important messages (from people the user writes to, threads they answered, important labels), then groups (promotions, social, notifications, old, senders to unsubscribe from) with a suggested action each. Read-only: to act, the user runs `solomail apply <group> --yes`; ask them first."
    )]
    async fn mail_inbox(
        &self,
        Parameters(a): Parameters<InboxArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = tokio::task::spawn_blocking(move || inbox(a.days))
            .await
            .unwrap_or_else(|e| Err(anyhow::anyhow!("mail_inbox panicked: {e}")));
        Ok(answer("mail_inbox", out))
    }

    #[tool(
        annotations(read_only_hint = true, open_world_hint = false),
        description = "People in the user's mail: how many messages each wrote to the user, how many the user sent them, threads where both wrote, the last date. Filter by part of a name or address."
    )]
    async fn mail_people(
        &self,
        Parameters(a): Parameters<PeopleArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let out = tokio::task::spawn_blocking(move || {
            people(a.filter.as_deref(), a.account.as_deref(), a.n_results)
        })
        .await
        .unwrap_or_else(|e| Err(anyhow::anyhow!("mail_people panicked: {e}")));
        Ok(answer("mail_people", out))
    }
}

impl Default for Server {
    fn default() -> Self {
        Self::new()
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for Server {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("solomail", env!("CARGO_PKG_VERSION")))
            .with_instructions(INSTRUCTIONS)
    }
}

pub async fn serve() -> Result<()> {
    let service = Server::new().serve(rmcp::transport::stdio()).await?;
    service.waiting().await?;
    Ok(())
}
