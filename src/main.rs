#[macro_use]
extern crate horrorshow;

mod asns;
mod webservice;

use mimalloc::MiMalloc;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

use crate::asns::Asns;
use crate::webservice::{Config, WebService};
use clap::error::ErrorKind;
use clap::{Arg, ArgAction, Command};
use http::{HeaderValue, Uri};
use log::{debug, error, info, warn, LevelFilter};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

const DEFAULT_PORT: u16 = 53661;

#[tokio::main]
async fn main() {
    let mut cmd = Command::new("iptoasn-webservice")
        .version(env!("CARGO_PKG_VERSION"))
        .author("Frank Denis <github@pureftpd.org>")
        .about("IP to ASN webservice")
        .arg(
            Arg::new("listen_addr")
                .short('l')
                .long("listen")
                .value_name("listen_addr")
                .help(
                    "Address:port or hostname:port to listen to; can be repeated. \
                     Hostnames are resolved and every IPv4/IPv6 address is used. \
                     IPv6 addresses must be enclosed in brackets, e.g. [::]:53661 \
                     [default: 127.0.0.1:53661 and [::1]:53661]",
                )
                .action(ArgAction::Append),
        )
        .arg(
            Arg::new("v4")
                .short('4')
                .long("v4")
                .help("Only listen on IPv4")
                .action(ArgAction::SetTrue)
                .conflicts_with("v6"),
        )
        .arg(
            Arg::new("v6")
                .short('6')
                .long("v6")
                .help("Only listen on IPv6")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("db_url")
                .short('u')
                .long("dburl")
                .value_name("db_url")
                .help("URL of the database")
                .default_value("https://iptoasn.com/data/ip2asn-combined.tsv.gz"),
        )
        .arg(
            Arg::new("refresh_delay")
                .short('r')
                .long("refresh")
                .value_name("refresh_delay")
                .help("Database refresh delay (minutes, 0 to disable)")
                .default_value("60")
                .value_parser(clap::value_parser!(u64)),
        )
        .arg(
            Arg::new("cors")
                .long("cors")
                .value_name("origin")
                .help(
                    "Send an Access-Control-Allow-Origin header with this origin \
                     (e.g. http://server.example.org:8080, or * for any origin). \
                     No CORS header is sent if omitted",
                ),
        )
        .arg(
            Arg::new("debug")
                .short('d')
                .long("debug")
                .help("Print debug information (database loading, requests, results, errors)")
                .action(ArgAction::SetTrue),
        );
    let matches = cmd.get_matches_mut();

    let debug_enabled = matches.get_flag("debug");
    init_logger(debug_enabled);

    let only_v4 = matches.get_flag("v4");
    let only_v6 = matches.get_flag("v6");
    let listen_specs: Option<Vec<String>> = matches
        .get_many::<String>("listen_addr")
        .map(|specs| specs.cloned().collect());
    let listen_addrs = match &listen_specs {
        Some(specs) => match resolve_listen_addrs(specs, only_v4, only_v6).await {
            Ok(addrs) => addrs,
            Err((kind, msg)) => cmd.error(kind, msg).exit(),
        },
        None => {
            let mut addrs = Vec::new();
            if !only_v6 {
                addrs.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_PORT));
            }
            if !only_v4 {
                addrs.push(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), DEFAULT_PORT));
            }
            addrs
        }
    };

    let cors_origin = match matches.get_one::<String>("cors") {
        None => None,
        Some(origin) => match normalize_cors_origin(origin) {
            Ok(value) => Some(value),
            Err(e) => cmd
                .error(
                    ErrorKind::InvalidValue,
                    format!("invalid value '{origin}' for '--cors <origin>': {e}"),
                )
                .exit(),
        },
    };

    let db_url = matches.get_one::<String>("db_url").unwrap();
    let refresh_delay = *matches.get_one::<u64>("refresh_delay").unwrap();

    debug!("Debug mode enabled");
    debug!("Listen addresses: {:?}", listen_addrs);
    debug!(
        "CORS origin: {}",
        cors_origin
            .as_ref()
            .and_then(|v| v.to_str().ok())
            .unwrap_or("(none)")
    );
    debug!("Database URL: {}, refresh delay: {} min", db_url, refresh_delay);

    // Create HTTP client once if URL is HTTP/HTTPS
    let http_client = if db_url.starts_with("http://") || db_url.starts_with("https://") {
        Some(reqwest::Client::new())
    } else {
        None
    };

    let asns = match get_asns(db_url, http_client.as_ref()).await {
        Ok(asns) => asns,
        Err(e) => {
            error!("Failed to load initial database: {e}");
            error!("Application cannot start without initial data");
            std::process::exit(1);
        }
    };
    let asns_arc = Arc::new(RwLock::new(Arc::new(asns)));

    // Only start the refresh task if refresh_delay > 0
    if refresh_delay > 0 {
        let asns_arc_t = asns_arc.clone();
        let db_url_t = db_url.clone();
        let http_client_t = http_client.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(refresh_delay * 60)).await;
                update_asns(&asns_arc_t, &db_url_t, http_client_t.as_ref()).await;
            }
        });
        info!(
            "Automatic database refresh enabled (every {} minutes)",
            refresh_delay
        );
    } else {
        info!("Automatic database refresh disabled");
    }

    let config = Config { cors_origin };
    // With the default addresses, keep running if one address family is unavailable
    let require_all = listen_specs.is_some() || only_v4 || only_v6;
    if let Err(e) = WebService::start(asns_arc, &listen_addrs, require_all, config).await {
        error!("{e}");
        std::process::exit(1);
    }
}

/// Turns `--listen` values into socket addresses. Each value is either an IP
/// literal with a port (`1.2.3.4:80`, `[::1]:80`) or `hostname:port`, in which
/// case all the IPv4 and IPv6 addresses the name resolves to are used.
async fn resolve_listen_addrs(
    specs: &[String],
    only_v4: bool,
    only_v6: bool,
) -> Result<Vec<SocketAddr>, (ErrorKind, String)> {
    let family_ok =
        |addr: &SocketAddr| !((only_v4 && addr.is_ipv6()) || (only_v6 && addr.is_ipv4()));
    let mut result: Vec<SocketAddr> = Vec::new();

    for spec in specs {
        let spec = spec.trim();
        if let Ok(addr) = spec.parse::<SocketAddr>() {
            if !family_ok(&addr) {
                let (flag, family) = if only_v4 { ("--v4", "IPv6") } else { ("--v6", "IPv4") };
                return Err((
                    ErrorKind::ArgumentConflict,
                    format!("{flag} was given, but the listen address {addr} is {family}"),
                ));
            }
            if !result.contains(&addr) {
                result.push(addr);
            }
            continue;
        }

        let invalid = |reason: &str| {
            (
                ErrorKind::InvalidValue,
                format!("invalid value '{spec}' for '--listen <listen_addr>': {reason}"),
            )
        };
        let (host, port) = spec
            .rsplit_once(':')
            .ok_or_else(|| invalid("expected address:port or hostname:port"))?;
        if host.is_empty() {
            return Err(invalid("missing address or hostname"));
        }
        if host.contains(':') || host.starts_with('[') {
            return Err(invalid(
                "IPv6 addresses must be enclosed in brackets, e.g. [::1]:53661",
            ));
        }
        let port: u16 = port.parse().map_err(|_| invalid("invalid port"))?;

        let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| invalid(&format!("cannot resolve '{host}': {e}")))?
            .collect();
        debug!("Listen hostname {} resolved to {:?}", host, resolved);

        let mut usable = 0;
        for addr in resolved.into_iter().filter(|a| family_ok(a)) {
            usable += 1;
            if !result.contains(&addr) {
                result.push(addr);
            }
        }
        if usable == 0 {
            let family = if only_v4 {
                " IPv4"
            } else if only_v6 {
                " IPv6"
            } else {
                ""
            };
            return Err((
                ErrorKind::ArgumentConflict,
                format!("the listen hostname '{host}' does not resolve to any{family} address"),
            ));
        }
    }
    Ok(result)
}

fn init_logger(debug_enabled: bool) {
    let mut builder = env_logger::Builder::from_env(env_logger::Env::default());
    if debug_enabled {
        // Debug output for this program only; dependencies keep the RUST_LOG level
        builder.filter_module(module_path!(), LevelFilter::Debug);
    }
    builder.init();
}

/// Validates a CORS origin and normalizes it to the form browsers send in the
/// `Origin` header: `scheme://host[:port]`, without the scheme's default port.
fn normalize_cors_origin(origin: &str) -> Result<HeaderValue, String> {
    let origin = origin.trim();
    if origin == "*" {
        return Ok(HeaderValue::from_static("*"));
    }
    let with_scheme = if origin.contains("://") {
        origin.to_owned()
    } else {
        format!("http://{origin}")
    };
    let uri: Uri = with_scheme
        .parse()
        .map_err(|e| format!("not a valid origin ({e})"))?;
    let scheme = uri.scheme_str().unwrap_or("");
    let default_port = match scheme {
        "http" => 80,
        "https" => 443,
        _ => return Err("the scheme must be http or https".to_owned()),
    };
    let authority = uri.authority().ok_or("missing host")?;
    if authority.as_str().contains('@') {
        return Err("user information is not allowed".to_owned());
    }
    if !matches!(uri.path(), "" | "/") || uri.query().is_some() {
        return Err("an origin must not contain a path or query".to_owned());
    }
    let host = authority.host();
    if host.is_empty() {
        return Err("missing host".to_owned());
    }
    let normalized = match authority.port_u16() {
        Some(port) if port != default_port => format!("{scheme}://{host}:{port}"),
        _ => format!("{scheme}://{host}"),
    };
    HeaderValue::from_str(&normalized).map_err(|e| e.to_string())
}

async fn get_asns(
    db_url: &str,
    http_client: Option<&reqwest::Client>,
) -> Result<Asns, &'static str> {
    info!("Retrieving ASNs");
    let started = std::time::Instant::now();
    let asns = Asns::new(db_url, http_client).await?;
    info!("ASNs loaded");
    debug!("Database loaded in {:.2?}", started.elapsed());
    Ok(asns)
}

async fn update_asns(
    asns_arc: &Arc<RwLock<Arc<Asns>>>,
    db_url: &str,
    http_client: Option<&reqwest::Client>,
) {
    info!("Attempting to update ASN database");
    let asns = match get_asns(db_url, http_client).await {
        Ok(asns) => asns,
        Err(e) => {
            warn!("Failed to update ASN database: {e}");
            warn!("Continuing with existing data");
            return;
        }
    };
    let asns_arc_new = Arc::new(asns);
    let mut asns_arc_w = asns_arc.write().unwrap();
    *asns_arc_w = asns_arc_new;
    info!("ASN database successfully updated");
}

#[cfg(test)]
mod tests {
    use super::{normalize_cors_origin, resolve_listen_addrs};
    use std::net::SocketAddr;

    async fn listen(specs: &[&str], v4: bool, v6: bool) -> Result<Vec<SocketAddr>, String> {
        let specs: Vec<String> = specs.iter().map(|s| s.to_string()).collect();
        resolve_listen_addrs(&specs, v4, v6).await.map_err(|(_, msg)| msg)
    }

    #[tokio::test]
    async fn listen_addresses() {
        let both = listen(&["0.0.0.0:80", "[::]:80", "0.0.0.0:80"], false, false).await;
        assert_eq!(
            both.unwrap(),
            vec!["0.0.0.0:80".parse().unwrap(), "[::]:80".parse().unwrap()]
        );
        assert!(listen(&["0.0.0.0:80"], false, true).await.is_err());
        assert!(listen(&["[::]:80"], true, false).await.is_err());
        assert!(listen(&["::1:80"], false, false).await.is_err());
        assert!(listen(&["localhost"], false, false).await.is_err());
        assert!(listen(&["localhost:http"], false, false).await.is_err());

        let v4 = listen(&["localhost:8080"], true, false).await.unwrap();
        assert!(!v4.is_empty() && v4.iter().all(|a| a.is_ipv4() && a.port() == 8080));
    }

    fn norm(s: &str) -> Result<String, String> {
        normalize_cors_origin(s).map(|v| v.to_str().unwrap().to_owned())
    }

    #[test]
    fn cors_origin_normalization() {
        assert_eq!(norm("*").unwrap(), "*");
        assert_eq!(norm("server.example.org").unwrap(), "http://server.example.org");
        assert_eq!(norm("server.example.org:80").unwrap(), "http://server.example.org");
        assert_eq!(norm("server.example.org:8080").unwrap(), "http://server.example.org:8080");
        assert_eq!(norm("https://server.example.org:443/").unwrap(), "https://server.example.org");
        assert_eq!(norm("http://[::1]:8080").unwrap(), "http://[::1]:8080");
        assert!(norm("ftp://server.example.org").is_err());
        assert!(norm("http://server.example.org/path").is_err());
        assert!(norm("http://user@server.example.org").is_err());
    }
}
