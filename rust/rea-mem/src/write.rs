use crate::proto::{Fail, Reply};
use serde_json::Value;

pub fn run(_req: &Value) -> Reply {
    Err(Fail::unsupported("not implemented yet"))
}
