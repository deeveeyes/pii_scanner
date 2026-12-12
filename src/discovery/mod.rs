pub mod drives;
pub mod walker;

pub use drives::discover_drives;
pub use walker::{WalkEvent, validate_magic_bytes, walk_roots};
