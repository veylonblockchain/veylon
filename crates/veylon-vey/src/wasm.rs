//! The same checks in the browser: the page, the extension and the phone app use these three calls.

use crate::{agree, open_site, Answer, Checked, SiteRecord};
use serde::Serialize;
use veylon_storage::Manifest;
use wasm_bindgen::prelude::*;

fn err(e: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&e.to_string())
}

fn json<T: Serialize>(v: &T) -> Result<String, JsValue> {
    serde_json::to_string(v).map_err(err)
}

/// One resolver's answer, checked. Returns the checked answer as JSON.
#[wasm_bindgen]
pub fn vey_check_answer(answer: &str, chain_id: &str, name: &str, nonce: &str) -> Result<String, JsValue> {
    let a: Answer = serde_json::from_str(answer).map_err(err)?;
    json(&a.verify(chain_id, name, nonce).map_err(err)?)
}

/// `checked` is a JSON list of results of [`vey_check_answer`]; returns the one to use.
#[wasm_bindgen]
pub fn vey_agree(checked: &str, need: usize) -> Result<String, JsValue> {
    let list: Vec<Checked> = serde_json::from_str(checked).map_err(err)?;
    json(agree(&list, need).map_err(err)?)
}

#[derive(Serialize)]
struct Out {
    path: String,
    mime: &'static str,
    data: String,
}

/// `shards` is a JSON list of `[index, hex]`. Returns `{files:[{path,mime,data(hex)}], refused}`.
#[wasm_bindgen]
pub fn vey_open_site(record: &str, manifest: &str, shards: &str) -> Result<String, JsValue> {
    let record: SiteRecord = serde_json::from_str(record).map_err(err)?;
    let manifest: Manifest = serde_json::from_str(manifest).map_err(err)?;
    let shards: Vec<(usize, String)> = serde_json::from_str(shards).map_err(err)?;
    // an unreadable fragment counts as refused like any other bad one
    let shards = shards.into_iter().map(|(i, h)| (i, hex::decode(h).unwrap_or_default())).collect();
    let (files, refused) = open_site(&record, &manifest, shards).map_err(err)?;
    let files: Vec<Out> = files.into_iter().map(|f| Out { mime: crate::content_type(&f.path), data: hex::encode(&f.data), path: f.path }).collect();
    json(&serde_json::json!({ "files": files, "refused": refused }))
}
