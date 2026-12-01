use axum::http::{HeaderValue, Method, header};
use tower_http::cors::CorsLayer;

pub(super) fn layer(origins: &[String]) -> anyhow::Result<CorsLayer> {
    let origins = origins
        .iter()
        .map(|origin| {
            anyhow::ensure!(
                !origin.contains('*'),
                "CORS origins cannot contain wildcards"
            );
            let url = url::Url::parse(origin)?;
            anyhow::ensure!(
                matches!(url.scheme(), "http" | "https")
                    && url.host_str().is_some()
                    && !url.host_str().is_some_and(|host| host.contains('*'))
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.path() == "/"
                    && url.query().is_none()
                    && url.fragment().is_none(),
                "CORS origins must contain an HTTP(S) scheme, host and optional port"
            );
            Ok(HeaderValue::from_str(&url.origin().ascii_serialization())?)
        })
        .collect::<anyhow::Result<Vec<_>>>()?;

    Ok(CorsLayer::new()
        .allow_origin(origins)
        .allow_credentials(true)
        .allow_headers([header::CONTENT_TYPE])
        .allow_methods([
            Method::GET,
            Method::HEAD,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, body::Body, http::Request, routing::get};
    use tower::ServiceExt;

    #[tokio::test]
    async fn credentialed_cors_requires_an_explicit_trusted_origin() {
        for (origins, request_origin, allowed) in [
            (vec![], "https://untrusted.example", false),
            (
                vec!["https://console.example".to_owned()],
                "https://console.example",
                true,
            ),
            (
                vec!["https://console.example".to_owned()],
                "https://untrusted.example",
                false,
            ),
        ] {
            let app = Router::new()
                .route("/", get(|| async { "ok" }))
                .layer(layer(&origins).unwrap());
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/")
                        .header(header::ORIGIN, request_origin)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response
                    .headers()
                    .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                    .is_some(),
                allowed
            );
            if allowed {
                assert_eq!(
                    response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
                    request_origin
                );
                assert_eq!(
                    response.headers()[header::ACCESS_CONTROL_ALLOW_CREDENTIALS],
                    "true"
                );
            }
            let preflight = app
                .oneshot(
                    Request::builder()
                        .method(Method::OPTIONS)
                        .uri("/")
                        .header(header::ORIGIN, request_origin)
                        .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
                        .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "content-type")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                preflight
                    .headers()
                    .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                    .is_some(),
                allowed
            );
            if allowed {
                assert_eq!(
                    preflight.headers()[header::ACCESS_CONTROL_ALLOW_HEADERS],
                    "content-type"
                );
                assert!(
                    preflight.headers()[header::ACCESS_CONTROL_ALLOW_METHODS]
                        .to_str()
                        .unwrap()
                        .contains("POST")
                );
            }
        }
    }

    #[test]
    fn origins_reject_wildcards_credentials_and_paths() {
        for origin in [
            "*",
            "https://*.example.com",
            "https://console.*.example.com",
            "https://%2a.example.com",
            "null",
            "https://console.example/path",
            "https://user:password@console.example",
            "https://console.example?query",
            "https://console.example#fragment",
        ] {
            assert!(layer(&[origin.to_owned()]).is_err());
        }
    }
}
