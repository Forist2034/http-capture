use std::{ffi::CStr, time::SystemTime};

pub struct FilePath {
    pub path: &'static str,
    pub c_path: &'static CStr,
}
impl FilePath {
    pub const fn new_throw(c_path: &'static CStr) -> Self {
        Self {
            path: match c_path.to_str() {
                Ok(v) => v,
                Err(_) => panic!("invalid path"),
            },
            c_path,
        }
    }
}
pub const INFO_FILE: FilePath = FilePath::new_throw(c"info.json");
pub const MITMDUMP_VERSION_FILE: FilePath = FilePath::new_throw(c"mitmdump_version");
pub const MITMDUMP_DATA_FILE: FilePath = FilePath::new_throw(c"mitmdump");
pub const MITMDUMP_LOG_FILE: FilePath = FilePath::new_throw(c"mitmdump.txt.log");
pub const SSL_KEY_FILE: FilePath = FilePath::new_throw(c"sslkeylog.txt");

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Info {
    pub id: uuid::Uuid,
    pub start_time: SystemTime,
    pub end_time: SystemTime,
}
