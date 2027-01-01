use std::env;
use tokio::net::TcpListener;
use vw_run::{
    firestore::Firestore,
    http::BoxError,
    proxy::{Config, State, serve},
    store::Store,
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), BoxError> {
    let cfg = Config::from_env();
    let db = env::var("FIRESTORE_DB").unwrap_or_else(|_| "vaultwarden-db".into());
    let shared_folder = env::var("DRIVE_FOLDER_ID").ok();
    let fs = Firestore::connect(&db).await?;
    let store = Store::connect_and_hydrate(fs, &cfg.data_dir, shared_folder.as_deref()).await?;

    let has_override = cfg.signups_override.is_some();
    let allow_signups = cfg.signups_override.unwrap_or(!store.locked());
    let st = State::new(cfg, store);
    st.start_vw(allow_signups).await?;
    st.store.lock().await.sync(false, has_override).await?;

    let port = env::var("PORT").unwrap_or_else(|_| "8080".into());
    let listener = TcpListener::bind(format!("0.0.0.0:{port}")).await?;
    serve(listener, st).await
}
