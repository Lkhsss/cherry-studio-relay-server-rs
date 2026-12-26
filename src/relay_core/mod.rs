//! Platform-free session/forwarding rules, mirroring `src/core/`.

pub mod forwarding;
pub mod grant;
pub mod ports;
pub mod session;

pub use forwarding::{BufferBudget, ForwardingDirection, RateBudget};
pub use grant::{AccessGrantPolicy, AccessGrantRejection, AccessGrantVerifier};
pub use ports::{PeerData, RelayPeer};
pub use session::{RelaySession, SessionState};
