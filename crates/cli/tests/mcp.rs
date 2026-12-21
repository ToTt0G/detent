//! `detent mcp` end to end: an `rmcp` client talks to the server over an
//! in-memory pipe, against fake data.

#![allow(clippy::unwrap_used, reason = "tests")]

use std::{path::Path, sync::Arc};

use detent_cli::{
    args::{FakeSet, FakeTiming},
    backend::FakeBackend,
    mcp::{DetentMcp, names},
};
use rmcp::{
    RoleClient, ServiceError, ServiceExt,
    model::{CallToolRequestParams, CallToolResult, ErrorCode, Tool},
    service::RunningService,
};
use serde_json::{Value, json};

async fn connect(allow_install: bool) -> RunningService<RoleClient, ()> {
    let backend = Arc::new(FakeBackend::new(FakeSet::Prototype, FakeTiming::Instant));
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    tokio::spawn(async move {
        let server = DetentMcp::new(backend, allow_install)
            .serve(server_io)
            .await
            .unwrap();
        let _ = server.waiting().await;
    });
    ().serve(client_io).await.unwrap()
}

async fn tools(c: &RunningService<RoleClient, ()>) -> Vec<Tool> {
    c.list_tools(None).await.unwrap().tools
}

async fn call(
    c: &RunningService<RoleClient, ()>,
    name: &'static str,
    args: Value,
) -> Result<CallToolResult, ServiceError> {
    let Value::Object(map) = args else {
        panic!("arguments must be an object")
    };
    c.call_tool(CallToolRequestParams::new(name).with_arguments(map))
        .await
}

fn structured(r: &CallToolResult) -> &Value {
    r.structured_content.as_ref().unwrap()
}

fn assert_valid(stem: &str, doc: &Value) {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("schema/v1/{stem}.schema.json"));
    let schema: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let v = jsonschema::validator_for(&schema).unwrap();
    let errors: Vec<String> = v.iter_errors(doc).map(|e| e.to_string()).collect();
    assert!(errors.is_empty(), "{stem}: {errors:#?}");
}

#[tokio::test]
async fn read_only_server_lists_four_read_only_tools() {
    let c = connect(false).await;
    let info = c.peer_info().unwrap();
    assert_eq!(info.server_info.as_ref().unwrap().name, "detent");
    assert!(
        info.instructions
            .as_deref()
            .unwrap()
            .contains("third-party text")
    );

    let t = tools(&c).await;
    let names: Vec<&str> = t.iter().map(|t| t.name.as_ref()).collect();
    assert_eq!(
        names,
        ["scan", "list_updates", "get_device", "list_history"]
    );
    for tool in &t {
        let a = tool.annotations.as_ref().unwrap();
        assert_eq!(a.read_only_hint, Some(true), "{}", tool.name);
        assert_eq!(a.destructive_hint, Some(false), "{}", tool.name);
        assert!(tool.output_schema.is_some(), "{}", tool.name);
        assert!(
            tool.description
                .as_deref()
                .unwrap()
                .contains("untrusted_fields"),
            "{}",
            tool.name
        );
    }
    c.cancel().await.unwrap();
}

#[tokio::test]
async fn install_tools_are_refused_without_the_flag() {
    let c = connect(false).await;
    for name in [names::INSTALL_UPDATES, names::UNDO_LAST] {
        let e = call(&c, name, json!({"all": true})).await.unwrap_err();
        let ServiceError::McpError(e) = e else {
            panic!("expected an MCP error, got {e:?}")
        };
        assert_eq!(e.code, ErrorCode::INVALID_PARAMS);
        assert!(e.message.contains("--allow-install"), "{}", e.message);
    }
    // And nothing happened: the history still has only the seeded entry.
    let h = call(&c, names::LIST_HISTORY, json!({})).await.unwrap();
    assert_eq!(
        structured(&h)["data"]["entries"].as_array().unwrap().len(),
        1
    );
    c.cancel().await.unwrap();
}

#[tokio::test]
async fn allow_install_adds_two_destructive_tools_that_mention_confirmation() {
    let c = connect(true).await;
    let t = tools(&c).await;
    assert_eq!(t.len(), 6);
    for name in [names::INSTALL_UPDATES, names::UNDO_LAST] {
        let tool = t.iter().find(|t| t.name == name).unwrap();
        let a = tool.annotations.as_ref().unwrap();
        assert_eq!(a.read_only_hint, Some(false));
        assert_eq!(a.destructive_hint, Some(true));
        let d = tool.description.as_deref().unwrap();
        assert!(d.contains("you cannot confirm it"), "{d}");
    }
    c.cancel().await.unwrap();
}

#[tokio::test]
async fn read_only_tools_return_the_cli_documents() {
    let c = connect(false).await;

    let scan = call(&c, names::SCAN, json!({})).await.unwrap();
    assert_eq!(scan.is_error, Some(false));
    let doc = structured(&scan);
    assert_valid("scan", doc);
    assert!(
        doc["untrusted_fields"]
            .as_array()
            .unwrap()
            .contains(&json!("data.devices[].name"))
    );
    // The text content carries the same JSON.
    let text = scan.content[0].as_text().unwrap().text.clone();
    assert_eq!(&serde_json::from_str::<Value>(&text).unwrap(), doc);

    // get_device before list_updates: no update known yet.
    let gpu_id = doc["data"]["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == "NVIDIA GeForce RTX 4070")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let d = call(&c, names::GET_DEVICE, json!({"id": gpu_id}))
        .await
        .unwrap();
    assert_valid("device", structured(&d));
    assert_eq!(structured(&d)["data"]["updates_checked"], false);
    assert!(structured(&d)["data"]["update"].is_null());

    let u = call(&c, names::LIST_UPDATES, json!({})).await.unwrap();
    assert_valid("updates", structured(&u));
    assert_eq!(
        structured(&u)["data"]["updates"].as_array().unwrap().len(),
        5
    );

    let d = call(&c, names::GET_DEVICE, json!({"id": gpu_id.to_lowercase()}))
        .await
        .unwrap();
    assert_eq!(structured(&d)["data"]["updates_checked"], true);
    assert_eq!(structured(&d)["data"]["update"]["version"], "581.42.0.0");

    let h = call(&c, names::LIST_HISTORY, json!({})).await.unwrap();
    assert_valid("history", structured(&h));
    c.cancel().await.unwrap();
}

#[tokio::test]
async fn tool_failures_are_error_results_with_the_error_document() {
    let c = connect(false).await;
    let r = call(&c, names::GET_DEVICE, json!({"id": "NOPE\\1"}))
        .await
        .unwrap();
    assert_eq!(r.is_error, Some(true));
    let doc = structured(&r);
    assert_valid("error", doc);
    assert_eq!(doc["data"]["error"], "not_found");
    c.cancel().await.unwrap();
}

#[tokio::test]
async fn bad_arguments_and_unknown_tools_are_protocol_errors() {
    let c = connect(false).await;
    for (name, args) in [
        (names::GET_DEVICE, json!({})),
        (names::SCAN, json!({"surprise": 1})),
        ("format_disk", json!({})),
    ] {
        let e = call(&c, name, args).await.unwrap_err();
        let ServiceError::McpError(e) = e else {
            panic!("expected an MCP error, got {e:?}")
        };
        assert_eq!(e.code, ErrorCode::INVALID_PARAMS, "{name}");
    }
    c.cancel().await.unwrap();
}

#[tokio::test]
async fn install_then_undo_with_allow_install() {
    let c = connect(true).await;
    let u = call(&c, names::LIST_UPDATES, json!({})).await.unwrap();
    let audio = structured(&u)["data"]["updates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["category"] == "audio")
        .unwrap()["id"]
        .clone();

    let r = call(&c, names::INSTALL_UPDATES, json!({"ids": [audio]}))
        .await
        .unwrap();
    assert_eq!(r.is_error, Some(false), "{r:?}");
    let doc = structured(&r);
    assert_valid("install", doc);
    // The flaky fake driver fails once, then the automatic retry succeeds.
    assert_eq!(doc["data"]["summary"]["installed"], 1);
    assert_eq!(doc["data"]["batch"], 2);

    let r = call(&c, names::UNDO_LAST, json!({})).await.unwrap();
    let doc = structured(&r);
    assert_valid("undo", doc);
    assert_eq!(doc["data"]["entry"], 2);
    assert_eq!(doc["data"]["items"][0]["succeeded"], true);

    let r = call(&c, names::INSTALL_UPDATES, json!({"ids": ["wu:nope:1"]}))
        .await
        .unwrap();
    assert_eq!(r.is_error, Some(true));
    assert_eq!(structured(&r)["data"]["error"], "not_found");

    // Mixing explicit ids with skip/all/categories is rejected rather than
    // silently ignoring skip.
    let r = call(
        &c,
        names::INSTALL_UPDATES,
        json!({"ids": ["wu:nope:1"], "skip": ["display"]}),
    )
    .await
    .unwrap();
    assert_eq!(r.is_error, Some(true));
    assert_eq!(structured(&r)["data"]["error"], "usage");
    c.cancel().await.unwrap();
}
