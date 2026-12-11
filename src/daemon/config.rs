//! Local cache daemon settings.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use crate::github::runner_temp;
use crate::nar::STORE_DIR;
use crate::otel::OtelConfig;

use super::{events, state};

#[derive(Clone, Debug)]
pub struct DaemonConfig {
    pub bind_addr: SocketAddr,
    pub state_file: PathBuf,
    pub store_root: PathBuf,
    pub spool_dir: PathBuf,
    pub sign_key_path: Option<PathBuf>,
    pub priority: u32,
    pub upload_jobs: usize,
    pub encode_jobs: usize,
    pub queue_capacity: usize,
    pub passive_capture: bool,
    pub determinate_socket: PathBuf,
    pub otel: Option<OtelConfig>,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            state_file: PathBuf::from(state::DEFAULT_PATH),
            store_root: PathBuf::from(STORE_DIR),
            spool_dir: runner_temp().join("gha-nix-cache-spool"),
            sign_key_path: None,
            priority: 30,
            upload_jobs: 8,
            encode_jobs: 4,
            queue_capacity: 2048,
            passive_capture: true,
            determinate_socket: PathBuf::from(events::DETERMINATE_SOCKET),
            otel: None,
        }
    }
}
