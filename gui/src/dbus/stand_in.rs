//! Test support: run D-Bus code against a stand-in service, without a bus
//!
//! The two ends of a socket talk to each other directly, so nothing on the
//! machine is touched. A stand-in proves only what it models: base it on the
//! source or a recording of the real service.

use zbus::connection::Builder;

/// Run `test` with a connection to a service set up by `serve`.
pub(crate) fn with_service<T, Fut>(
    serve: impl FnOnce(Builder<'static>) -> zbus::Result<Builder<'static>>,
    test: impl FnOnce(zbus::Connection) -> Fut,
) -> T
where
    Fut: std::future::Future<Output = T>,
{
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let (ours, theirs) = tokio::net::UnixStream::pair().unwrap();
        let server = Builder::unix_stream(theirs)
            .server(zbus::Guid::generate())
            .unwrap()
            .p2p();
        let server = serve(server).unwrap().build();
        let client = Builder::unix_stream(ours).p2p().build();
        let (_server, client) = futures::future::try_join(server, client).await.unwrap();
        test(client).await
    })
}
