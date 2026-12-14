use crate::asns::{Asn, Asns};
use horrorshow::prelude::*;
use http::header::{
    ACCEPT, ACCESS_CONTROL_ALLOW_ORIGIN, CACHE_CONTROL, CONTENT_TYPE, EXPIRES, VARY,
};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::{Body as _, Bytes};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use log::{debug, error, info, log_enabled, warn, Level};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::{Arc, RwLock};
use std::time::Instant;
use time::macros::format_description;
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tokio::task::JoinSet;

const TTL: u32 = 86_400;
const MAX_LOGGED_RESULT_LEN: usize = 2000;

pub struct Config {
    /// Value of the Access-Control-Allow-Origin header; no header if `None`
    pub cors_origin: Option<HeaderValue>,
}

enum OutputType {
    Json,
    Html,
}

#[derive(Default, Serialize, Deserialize)]
struct IpLookupResponse {
    ip: String,
    announced: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    net_range: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    as_number: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    as_country_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    as_description: Option<String>,
}

/// Which kind of network list is being built; it decides the extra fields
/// shown for each network (the ones not already implied by the query).
#[derive(Clone, Copy, PartialEq)]
enum NetworkList {
    ByAs,
    ByCountry,
}

#[derive(Serialize)]
struct Network {
    first_ip: String,
    last_ip: String,
    net_range: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    as_number: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    as_description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    as_country_code: Option<String>,
}

impl Network {
    fn from_asn(asn: &Asn, list: NetworkList) -> Self {
        let by_country = list == NetworkList::ByCountry;
        Self {
            first_ip: asn.first_ip.to_string(),
            last_ip: asn.last_ip.to_string(),
            net_range: asn.net_range(),
            as_number: by_country.then_some(asn.number),
            as_description: by_country.then(|| asn.description.to_string()),
            as_country_code: (list == NetworkList::ByAs).then(|| asn.country.to_string()),
        }
    }
}

#[derive(Serialize)]
struct AsNetworksResponse {
    as_number: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    as_description: Option<String>,
    networks: Vec<Network>,
}

#[derive(Serialize)]
struct CountryNetworksResponse {
    country_code: String,
    networks: Vec<Network>,
}


impl IpLookupResponse {
    fn not_found(ip: String) -> Self {
        Self {
            ip,
            ..Default::default()
        }
    }
}

pub struct WebService;

impl WebService {
    async fn handle_request(
        req: Request<hyper::body::Incoming>,
        asns_arc: Arc<RwLock<Arc<Asns>>>,
        remote_addr: SocketAddr,
        config: Arc<Config>,
    ) -> Result<Response<Full<Bytes>>, Infallible> {
        let started = Instant::now();
        let method = req.method();
        let uri = req.uri().path();
        debug!(
            "Request from {}: {} {} (Accept: {})",
            remote_addr,
            method,
            req.uri(),
            req.headers()
                .get(ACCEPT)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("-")
        );

        let mut response = match (method, uri) {
            (&Method::GET, "/") => Self::index(),
            (&Method::GET, "/v1/as/ip") => {
                let client_ip = Self::extract_client_ip(req.headers(), remote_addr);
                Self::ip_lookup(&client_ip, req.headers(), asns_arc)?
            }
            (&Method::GET, path) if path.starts_with("/v1/as/ip/") => {
                let ip_s = path.strip_prefix("/v1/as/ip/").unwrap_or("");
                Self::ip_lookup(ip_s, req.headers(), asns_arc)?
            }
            (&Method::GET, path) if path.starts_with("/v1/as/net/") => {
                let as_s = path.strip_prefix("/v1/as/net/").unwrap_or("");
                Self::as_networks(as_s, req.headers(), asns_arc)?
            }
            (&Method::GET, path) if path.starts_with("/v1/country/ip/") => {
                let cc = path.strip_prefix("/v1/country/ip/").unwrap_or("");
                Self::country_networks(cc, req.headers(), asns_arc)?
            }
            _ => {
                debug!("No route for {} {}", method, uri);
                let mut response = Response::new(Full::new(Bytes::from("Not Found")));
                *response.status_mut() = StatusCode::NOT_FOUND;
                response
            }
        };
        if let Some(origin) = &config.cors_origin {
            response
                .headers_mut()
                .insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
        }
        debug!(
            "Response to {}: {} {} -> {} ({} bytes, {:.2?})",
            remote_addr,
            method,
            uri,
            response.status(),
            response.body().size_hint().exact().unwrap_or(0),
            started.elapsed()
        );
        Ok(response)
    }

    fn index() -> Response<Full<Bytes>> {
        let mut response = Response::new(Full::new(Bytes::from("iptoasn-webservice\n")));
        response.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        *response.status_mut() = StatusCode::OK;
        response
    }

    fn extract_client_ip(headers: &HeaderMap, remote_addr: SocketAddr) -> String {
        if let Some(ip_str) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
            return ip_str.to_string();
        }

        if let Some(forwarded) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(first_ip) = forwarded
                .split(',')
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return first_ip.to_string();
            }
        }

        remote_addr.ip().to_string()
    }

    fn accept_type(headers: &HeaderMap) -> OutputType {
        if let Some(accept) = headers.get(ACCEPT) {
            if let Ok(accept_str) = accept.to_str() {
                if accept_str.contains("application/json") {
                    return OutputType::Json;
                }
            }
        }
        OutputType::Html
    }

    fn cache_headers(headers: &mut HeaderMap) {
        let now = OffsetDateTime::now_utc();
        let expires = now + time::Duration::seconds(TTL as i64);

        let format = format_description!(
            "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
        );
        let expires_str = expires.format(&format).unwrap();

        headers.insert(
            CACHE_CONTROL,
            HeaderValue::from_str(&format!("max-age={}", TTL)).unwrap(),
        );
        headers.insert(EXPIRES, HeaderValue::from_str(&expires_str).unwrap());
        headers.insert(VARY, HeaderValue::from_static("Accept"));
    }

    fn output_json(response: &IpLookupResponse) -> Response<Full<Bytes>> {
        let json = serde_json::to_string(&response).unwrap();
        let mut response = Response::new(Full::new(Bytes::from(json)));

        response.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        Self::cache_headers(response.headers_mut());
        *response.status_mut() = StatusCode::OK;

        response
    }

    fn output_html(response: &IpLookupResponse) -> Response<Full<Bytes>> {
        let html = html! {
            head {
                title : "iptoasn lookup";
                meta(name="viewport", content="width=device-width, initial-scale=1");
                link(rel="stylesheet", href="https://maxcdn.bootstrapcdn.com/bootstrap/4.0.0-alpha.5/css/bootstrap.min.css", integrity="sha384-AysaV+vQoT3kOAXZkl02PThvDr8HYKPZhNT5h/CXfBThSRXQ6jW5DO2ekP5ViFdi", crossorigin="anonymous");
                style : "body { margin: 1em 4em }";
            }
            body(class="container-fluid") {
                header {
                    h1 : format_args!("Information for IP address: {}", response.ip);
                }
                table {
                    tr {
                        th : "Announced";
                        td {
                            @ if response.announced {
                                : "Yes";
                            } else {
                                : "No";
                            }
                        }
                    }
                    @ if response.announced {
                        tr {
                            th : "AS Number";
                            td : format_args!("AS{}", response.as_number.unwrap());
                        }
                        tr {
                            th : "AS Range";
                            td : format_args!("{} - {}", response.first_ip.as_ref().unwrap(), response.last_ip.as_ref().unwrap());
                        }
                        tr {
                            th : "Network Range";
                            td : response.net_range.as_ref().unwrap();
                        }
                        tr {
                            th : "AS Country Code";
                            td : response.as_country_code.as_ref().unwrap();
                        }
                        tr {
                            th : "AS Description";
                            td : response.as_description.as_ref().unwrap();
                        }
                    }
                }
                footer {
                    p { small {
                        : "Powered by ";
                        a(href="https://iptoasn.com") : "iptoasn.com";
                    } }
                }
            }
        }.into_string()
            .unwrap();
        let html = format!("<!DOCTYPE html>\n<html>{html}</html>");

        let mut response = Response::new(Full::new(Bytes::from(html)));
        response.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        Self::cache_headers(response.headers_mut());
        *response.status_mut() = StatusCode::OK;

        response
    }

    fn log_result<T: Serialize>(response: &T) {
        if !log_enabled!(Level::Debug) {
            return;
        }
        let json = serde_json::to_string(response).unwrap_or_default();
        match json.char_indices().nth(MAX_LOGGED_RESULT_LEN) {
            Some((cut, _)) => debug!(
                "Result: {}... (truncated, {} bytes in total)",
                &json[..cut],
                json.len()
            ),
            None => debug!("Result: {}", json),
        }
    }

    fn bad_request(msg: &str) -> Response<Full<Bytes>> {
        debug!("Bad request: {}", msg);
        let mut response = Response::new(Full::new(Bytes::from(format!("{msg}\n"))));
        response.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        *response.status_mut() = StatusCode::BAD_REQUEST;
        response
    }

    fn with_body(body: String, content_type: &'static str) -> Response<Full<Bytes>> {
        let mut response = Response::new(Full::new(Bytes::from(body)));
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
        Self::cache_headers(response.headers_mut());
        *response.status_mut() = StatusCode::OK;
        response
    }

    fn networks_html(title: String, networks: &[Network], list: NetworkList) -> String {
        let with_country = list == NetworkList::ByAs;
        let with_as = list == NetworkList::ByCountry;
        let html = html! {
            head {
                title : "iptoasn lookup";
                meta(name="viewport", content="width=device-width, initial-scale=1");
                link(rel="stylesheet", href="https://maxcdn.bootstrapcdn.com/bootstrap/4.0.0-alpha.5/css/bootstrap.min.css", integrity="sha384-AysaV+vQoT3kOAXZkl02PThvDr8HYKPZhNT5h/CXfBThSRXQ6jW5DO2ekP5ViFdi", crossorigin="anonymous");
                style : "body { margin: 1em 4em }";
            }
            body(class="container-fluid") {
                header {
                    h1 : &title;
                    p : format_args!("{} network(s)", networks.len());
                }
                table(class="table table-sm") {
                    tr {
                        th : "First IP";
                        th : "Last IP";
                        th : "Network Range";
                        @ if with_as {
                            th : "AS Number";
                            th : "AS Description";
                        }
                        @ if with_country {
                            th : "Country Code";
                        }
                    }
                    @ for n in networks {
                        tr {
                            td : &n.first_ip;
                            td : &n.last_ip;
                            td : &n.net_range;
                            @ if with_as {
                                td : n.as_number.map(|a| format!("AS{a}")).unwrap_or_default();
                                td : n.as_description.as_deref().unwrap_or("");
                            }
                            @ if with_country {
                                td : n.as_country_code.as_deref().unwrap_or("");
                            }
                        }
                    }
                }
                footer {
                    p { small {
                        : "Powered by ";
                        a(href="https://iptoasn.com") : "iptoasn.com";
                    } }
                }
            }
        }
        .into_string()
        .unwrap();
        format!("<!DOCTYPE html>\n<html>{html}</html>")
    }

    fn as_networks(
        as_s: &str,
        headers: &HeaderMap,
        asns_arc: Arc<RwLock<Arc<Asns>>>,
    ) -> Result<Response<Full<Bytes>>, Infallible> {
        let digits = as_s
            .strip_prefix("AS")
            .or_else(|| as_s.strip_prefix("as"))
            .unwrap_or(as_s);
        let number = match u32::from_str(digits) {
            Ok(n) if n > 0 => n,
            _ => return Ok(Self::bad_request("Invalid AS number")),
        };

        let asns = asns_arc.read().unwrap().clone();
        let found = asns.lookup_by_as_number(number);
        let response = AsNetworksResponse {
            as_number: number,
            as_description: found.first().map(|a| a.description.to_string()),
            networks: found.iter().map(|a| Network::from_asn(a, NetworkList::ByAs)).collect(),
        };
        debug!("AS{} lookup: {} network(s) found", number, response.networks.len());
        Self::log_result(&response);

        Ok(match Self::accept_type(headers) {
            OutputType::Json => Self::with_body(
                serde_json::to_string(&response).unwrap(),
                "application/json; charset=utf-8",
            ),
            OutputType::Html => {
                let title = match &response.as_description {
                    Some(d) => format!("Networks of AS{number} ({d})"),
                    None => format!("Networks of AS{number}"),
                };
                Self::with_body(
                    Self::networks_html(title, &response.networks, NetworkList::ByAs),
                    "text/html; charset=utf-8",
                )
            }
        })
    }

    fn country_networks(
        cc: &str,
        headers: &HeaderMap,
        asns_arc: Arc<RwLock<Arc<Asns>>>,
    ) -> Result<Response<Full<Bytes>>, Infallible> {
        if cc.len() != 2 || !cc.bytes().all(|b| b.is_ascii_alphabetic()) {
            return Ok(Self::bad_request("Invalid country code"));
        }
        let cc = cc.to_ascii_uppercase();

        let asns = asns_arc.read().unwrap().clone();
        let response = CountryNetworksResponse {
            networks: asns
                .lookup_by_country(&cc)
                .iter()
                .map(|a| Network::from_asn(a, NetworkList::ByCountry))
                .collect(),
            country_code: cc,
        };
        debug!(
            "Country {} lookup: {} network(s) found",
            response.country_code,
            response.networks.len()
        );
        Self::log_result(&response);

        Ok(match Self::accept_type(headers) {
            OutputType::Json => Self::with_body(
                serde_json::to_string(&response).unwrap(),
                "application/json; charset=utf-8",
            ),
            OutputType::Html => Self::with_body(
                Self::networks_html(
                    format!("Networks in country: {}", response.country_code),
                    &response.networks,
                    NetworkList::ByCountry,
                ),
                "text/html; charset=utf-8",
            ),
        })
    }

    fn output(output_type: &OutputType, response: &IpLookupResponse) -> Response<Full<Bytes>> {
        match *output_type {
            OutputType::Json => Self::output_json(response),
            OutputType::Html => Self::output_html(response),
        }
    }

    fn ip_lookup(
        ip_s: &str,
        headers: &HeaderMap,
        asns_arc: Arc<RwLock<Arc<Asns>>>,
    ) -> Result<Response<Full<Bytes>>, Infallible> {
        let ip = match std::net::IpAddr::from_str(ip_s) {
            Err(_) => {
                debug!("Invalid IP address: {:?}", ip_s);
                let response = IpLookupResponse::not_found(ip_s.to_owned());
                Self::log_result(&response);
                return Ok(Self::output(&Self::accept_type(headers), &response));
            }
            Ok(ip) => ip,
        };

        let asns = asns_arc.read().unwrap().clone();

        let found = match asns.lookup_by_ip(ip) {
            None => {
                debug!("IP {} lookup: not announced", ip);
                let response = IpLookupResponse::not_found(ip.to_string());
                Self::log_result(&response);
                return Ok(Self::output(&Self::accept_type(headers), &response));
            }
            Some(found) => found,
        };

        let response = IpLookupResponse {
            ip: ip.to_string(),
            announced: true,
            first_ip: Some(found.first_ip.to_string()),
            last_ip: Some(found.last_ip.to_string()),
            net_range: Some(found.net_range()),
            as_number: Some(found.number),
            as_country_code: Some(found.country.to_string()),
            as_description: Some(found.description.to_string()),
        };
        debug!("IP {} lookup: found in AS{}", ip, found.number);
        Self::log_result(&response);

        Ok(Self::output(&Self::accept_type(headers), &response))
    }

    fn bind(addr: SocketAddr) -> std::io::Result<TcpListener> {
        let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
        if addr.is_ipv6() {
            // Keep IPv6 sockets IPv6-only, so that the same port can also be
            // bound on IPv4 and --v6 really means "IPv6 only"
            socket.set_only_v6(true)?;
        }
        #[cfg(not(windows))]
        socket.set_reuse_address(true)?;
        socket.bind(&addr.into())?;
        socket.listen(1024)?;
        socket.set_nonblocking(true)?;
        TcpListener::from_std(socket.into())
    }

    /// Binds all `listen_addrs` and serves requests forever. If `require_all`
    /// is false, addresses that cannot be bound are skipped with a warning as
    /// long as at least one address could be bound.
    pub async fn start(
        asns_arc: Arc<RwLock<Arc<Asns>>>,
        listen_addrs: &[SocketAddr],
        require_all: bool,
        config: Config,
    ) -> Result<(), String> {
        let mut listeners = Vec::new();
        for &addr in listen_addrs {
            match Self::bind(addr) {
                Ok(listener) => {
                    info!("Listening on {}", addr);
                    listeners.push((addr, listener));
                }
                Err(e) if require_all => return Err(format!("Failed to bind to {addr}: {e}")),
                Err(e) => warn!("Failed to bind to {}: {}, skipping it", addr, e),
            }
        }
        if listeners.is_empty() {
            return Err("Could not bind to any listen address".to_owned());
        }

        info!("webservice ready");

        let config = Arc::new(config);
        let mut tasks = JoinSet::new();
        for (addr, listener) in listeners {
            tasks.spawn(Self::accept_loop(
                listener,
                addr,
                asns_arc.clone(),
                config.clone(),
            ));
        }
        while tasks.join_next().await.is_some() {}
        Ok(())
    }

    async fn accept_loop(
        listener: TcpListener,
        local_addr: SocketAddr,
        asns_arc: Arc<RwLock<Arc<Asns>>>,
        config: Arc<Config>,
    ) {
        loop {
            let (tcp, remote_addr) = match listener.accept().await {
                Ok(conn) => conn,
                Err(e) => {
                    error!("Failed to accept connection on {}: {}", local_addr, e);
                    continue;
                }
            };
            debug!("Connection from {} on {}", remote_addr, local_addr);
            let io = TokioIo::new(tcp);
            let asns_arc = asns_arc.clone();
            let config = config.clone();

            tokio::task::spawn(async move {
                let service = service_fn(move |req| {
                    let asns_arc = asns_arc.clone();
                    let config = config.clone();
                    async move { Self::handle_request(req, asns_arc, remote_addr, config).await }
                });

                if let Err(err) = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(io, service)
                    .await
                {
                    error!("Error serving connection from {}: {:?}", remote_addr, err);
                }
            });
        }
    }
}
