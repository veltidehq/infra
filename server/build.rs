//! Makes Cargo see a new migration.
fn main() {
    // `sqlx::migrate!` embeds the files, but Cargo does not see a new migration without this line.
    println!("cargo:rerun-if-changed=migrations");
}
