use crate::proto::{Fail, Reply};
use serde_json::Value;

pub fn run(_cmd: &str, _req: &Value) -> Reply {
    Err(Fail::unsupported("not implemented yet"))
}
