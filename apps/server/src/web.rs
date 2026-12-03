use crate::{AppState, router};
use axum::{
    Router,
    http::{HeaderValue, header},
    middleware,
    response::Response,
};
use std::{io, path::Path};
use tower_http::services::ServeDir;

/// Serve the public Trunk distribution and the management API on the same origin.
pub fn router_with_web(state: AppState, web_root: &Path) -> io::Result<Router> {
    if !web_root.join("index.html").metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Web root requires a regular index.html",
        ));
    }
    let site = Router::new()
        .fallback_service(ServeDir::new(web_root))
        .layer(middleware::map_response(web_headers));
    Ok(router(state).fallback_service(site))
}

async fn web_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; connect-src 'self' wss:; img-src 'self' data:; style-src 'self'; script-src 'self' 'wasm-unsafe-eval'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        ),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    response
}
