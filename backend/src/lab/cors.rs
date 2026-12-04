//! Lab switch "cors" (feature "vuln-lab"). VULNERABLE: reflects whatever `Origin` the client
//! sends in `Access-Control-Allow-Origin` together with `Access-Control-Allow-Credentials:
//! true`, and answers every CORS preflight positively — the classic "mirror the origin"
//! misconfiguration (ASVS 5.0.0 V3.4.2). The production build has no CORS at all (same-origin
//! SPA). Outermost layer, so it sees raw HTTP before gRPC-Web translation.
//!
//! On the lab stands nginx still forwards only POST to the backend (`limit_except POST`), so
//! preflights are answered only when the backend is reached directly; the reflected headers
//! appear on every proxied POST response.

use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use tower::{Layer, Service};

#[derive(Clone, Copy)]
pub struct LabCorsLayer {
    enabled: bool,
}

impl LabCorsLayer {
    pub fn new(enabled: bool) -> Self {
        Self { enabled }
    }
}

impl<S> Layer<S> for LabCorsLayer {
    type Service = LabCors<S>;
    fn layer(&self, inner: S) -> Self::Service {
        LabCors {
            inner,
            enabled: self.enabled,
        }
    }
}

#[derive(Clone)]
pub struct LabCors<S> {
    inner: S,
    enabled: bool,
}

fn reflect(headers: &mut http::HeaderMap, origin: &HeaderValue) {
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
        HeaderValue::from_static("true"),
    );
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("grpc-status, grpc-message"),
    );
    headers.append(header::VARY, HeaderValue::from_static("Origin"));
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for LabCors<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    ReqBody: Send + 'static,
    ResBody: Default + Send + 'static,
{
    type Response = Response<ResBody>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let origin = req
            .headers()
            .get(header::ORIGIN)
            .filter(|_| self.enabled)
            .cloned();
        let Some(origin) = origin else {
            return Box::pin(async move { inner.call(req).await });
        };
        tracing::warn!(target: "vuln_lab", "lab flag cors: reflecting an arbitrary Origin with credentials");

        if req.method() == Method::OPTIONS {
            // Preflight: allow everything that was asked for.
            let requested = req
                .headers()
                .get(header::ACCESS_CONTROL_REQUEST_HEADERS)
                .cloned()
                .unwrap_or_else(|| HeaderValue::from_static("content-type"));
            return Box::pin(async move {
                let mut res = Response::new(ResBody::default());
                *res.status_mut() = StatusCode::NO_CONTENT;
                let h = res.headers_mut();
                reflect(h, &origin);
                h.insert(
                    header::ACCESS_CONTROL_ALLOW_METHODS,
                    HeaderValue::from_static("POST, OPTIONS"),
                );
                h.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, requested);
                Ok(res)
            });
        }

        Box::pin(async move {
            let mut res = inner.call(req).await?;
            reflect(res.headers_mut(), &origin);
            Ok(res)
        })
    }
}
