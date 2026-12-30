//! Optional OTLP push and the OpenTelemetry resource, both read from the standard `OTEL_*`
//! environment variables. Used by [`Telemetry`](super::Telemetry) when it builds the meter
//! provider.
//!
//! * Push is on when `OTEL_EXPORTER_OTLP_ENDPOINT` or `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT`
//!   is set (and neither `OTEL_SDK_DISABLED=true` nor `OTEL_METRICS_EXPORTER=none`). The
//!   exporter speaks OTLP/gRPC only; it is configured entirely through the standard variables.
//! * The resource carries `service.name` and `service.version` by default, which
//!   `OTEL_RESOURCE_ATTRIBUTES` and `OTEL_SERVICE_NAME` can override.

use anyhow::Context;
use opentelemetry::KeyValue;
use opentelemetry_otlp::{
    WithTonicConfig,
    tonic_types::transport::{Certificate, ClientTlsConfig},
};
use opentelemetry_sdk::{
    Resource,
    resource::{EnvResourceDetector, ResourceDetector, TelemetryResourceDetector},
};

/// The controller's resource, from the environment.
pub(super) fn resource_from_env() -> Resource {
    let service_name = std::env::var("OTEL_SERVICE_NAME").ok();
    let detectors: [Box<dyn ResourceDetector>; 2] = [
        Box::new(TelemetryResourceDetector),
        Box::new(EnvResourceDetector::new()),
    ];
    resource(service_name, &detectors)
}

/// The controller's OpenTelemetry resource.
///
/// Precedence, lowest first: the built-in defaults (`service.name`,
/// `service.version`), then the SDK and `OTEL_RESOURCE_ATTRIBUTES` detectors,
/// then `OTEL_SERVICE_NAME`, as the specification orders them. The SDK's own
/// "provided" detector is left out because it always writes a `service.name`
/// (`unknown_service`) that would replace the default.
pub(super) fn resource(
    service_name_env: Option<String>,
    detectors: &[Box<dyn ResourceDetector>],
) -> Resource {
    let mut builder = Resource::builder_empty()
        .with_attribute(KeyValue::new("service.name", "agentdesktop-controller"))
        // Not the build version, which would start new series on every commit.
        .with_attribute(KeyValue::new("service.version", agentdesktop_core::VERSION))
        .with_detectors(detectors);
    if let Some(name) = service_name_env.filter(|name| !name.is_empty()) {
        builder = builder.with_attribute(KeyValue::new("service.name", name));
    }
    builder.build()
}

/// What the environment asks of the OTLP push exporter.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct OtlpSettings {
    /// Endpoint as written, for the startup log. Never holds credentials: the
    /// OTLP headers variable is not read here.
    pub(super) endpoint: String,
    pub(super) https: bool,
    /// PEM file with the CA that signed the collector's certificate.
    certificate: Option<std::path::PathBuf>,
}

/// Reads the standard `OTEL_*` variables from the process environment.
pub(super) fn settings_from_env() -> anyhow::Result<Option<OtlpSettings>> {
    settings(|name| std::env::var_os(name))
}

/// Reads the standard `OTEL_*` variables. `Ok(None)` means push is off.
///
/// Push is on when an OTLP endpoint is set, unless `OTEL_SDK_DISABLED=true` or
/// `OTEL_METRICS_EXPORTER=none`. The exporter speaks gRPC only, so any other
/// protocol is an error rather than being silently ignored.
fn settings(
    var: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> anyhow::Result<Option<OtlpSettings>> {
    let text = |name: &str| var(name).map(|value| value.to_string_lossy().into_owned());
    let nonempty = |name: &str| text(name).filter(|value| !value.is_empty());
    let is = |name: &str, expected: &str| {
        text(name).is_some_and(|value| value.eq_ignore_ascii_case(expected))
    };
    if is("OTEL_SDK_DISABLED", "true") || is("OTEL_METRICS_EXPORTER", "none") {
        return Ok(None);
    }
    let Some(endpoint) = nonempty("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT")
        .or_else(|| nonempty("OTEL_EXPORTER_OTLP_ENDPOINT"))
    else {
        return Ok(None);
    };
    for name in [
        "OTEL_EXPORTER_OTLP_METRICS_PROTOCOL",
        "OTEL_EXPORTER_OTLP_PROTOCOL",
    ] {
        if let Some(protocol) = nonempty(name)
            && !protocol.eq_ignore_ascii_case("grpc")
        {
            anyhow::bail!(
                "{name}={protocol} is not supported: controller metrics push uses OTLP/gRPC only \
                 (set it to \"grpc\" or unset it)"
            );
        }
    }
    let certificate = nonempty("OTEL_EXPORTER_OTLP_METRICS_CERTIFICATE")
        .or_else(|| nonempty("OTEL_EXPORTER_OTLP_CERTIFICATE"))
        .map(std::path::PathBuf::from);
    Ok(Some(OtlpSettings {
        https: endpoint.to_ascii_lowercase().starts_with("https://"),
        endpoint,
        certificate,
    }))
}

/// Builds the OTLP/gRPC exporter. Endpoint, headers, timeout and compression
/// come from the standard variables inside the exporter.
///
/// For an `https://` endpoint the tonic default trusts no root certificate, so
/// a TLS config is always supplied: the platform's roots, Mozilla's embedded
/// roots (for images without a CA bundle), and the CA from
/// `OTEL_EXPORTER_OTLP_CERTIFICATE` when set (a private CA in front of an
/// in-cluster collector).
pub(super) fn exporter(
    settings: &OtlpSettings,
) -> anyhow::Result<opentelemetry_otlp::MetricExporter> {
    let mut builder = opentelemetry_otlp::MetricExporter::builder().with_tonic();
    if settings.https {
        let mut tls = ClientTlsConfig::new().with_enabled_roots();
        if let Some(path) = &settings.certificate {
            let pem = std::fs::read(path)
                .with_context(|| format!("read OTLP CA certificate {}", path.display()))?;
            tls = tls.ca_certificate(Certificate::from_pem(pem));
        }
        builder = builder.with_tls_config(tls);
    }
    builder.build().context("build OTLP metric exporter")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(
        pairs: &'static [(&'static str, &'static str)],
    ) -> impl Fn(&str) -> Option<std::ffi::OsString> {
        move |name: &str| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| std::ffi::OsString::from(value))
        }
    }

    #[test]
    fn otlp_is_only_on_when_an_endpoint_is_set() {
        let settings = |pairs| settings(env(pairs)).expect("valid settings");
        assert_eq!(settings(&[]), None);
        assert_eq!(settings(&[("OTEL_EXPORTER_OTLP_ENDPOINT", "")]), None);
        let plain = settings(&[("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector:4317")]).unwrap();
        assert_eq!(plain.endpoint, "http://collector:4317");
        assert!(!plain.https);
        assert!(
            settings(&[(
                "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
                "https://collector:4317"
            )])
            .unwrap()
            .https
        );
        // The signal-specific endpoint wins.
        assert_eq!(
            settings(&[
                ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://generic:4317"),
                ("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "http://metrics:4317"),
            ])
            .unwrap()
            .endpoint,
            "http://metrics:4317"
        );
        // Switched off by the standard variables.
        assert_eq!(
            settings(&[
                ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector:4317"),
                ("OTEL_METRICS_EXPORTER", "none"),
            ]),
            None
        );
        assert_eq!(
            settings(&[
                ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector:4317"),
                ("OTEL_SDK_DISABLED", "TRUE"),
            ]),
            None
        );
    }

    #[test]
    fn a_ca_certificate_is_read_from_the_standard_variables() {
        let settings = |pairs| settings(env(pairs)).unwrap().unwrap();
        let both = settings(&[
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "https://collector:4317"),
            ("OTEL_EXPORTER_OTLP_CERTIFICATE", "/etc/ca/generic.pem"),
            (
                "OTEL_EXPORTER_OTLP_METRICS_CERTIFICATE",
                "/etc/ca/metrics.pem",
            ),
        ]);
        assert_eq!(both.certificate, Some("/etc/ca/metrics.pem".into()));
        let generic = settings(&[
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "https://collector:4317"),
            ("OTEL_EXPORTER_OTLP_CERTIFICATE", "/etc/ca/generic.pem"),
        ]);
        assert_eq!(generic.certificate, Some("/etc/ca/generic.pem".into()));
    }

    #[test]
    fn protocols_other_than_grpc_are_rejected_at_startup() {
        for (name, value) in [
            ("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf"),
            ("OTEL_EXPORTER_OTLP_PROTOCOL", "http/json"),
            ("OTEL_EXPORTER_OTLP_METRICS_PROTOCOL", "http/protobuf"),
            ("OTEL_EXPORTER_OTLP_PROTOCOL", "carrier-pigeon"),
        ] {
            let pairs: &'static [(&'static str, &'static str)] = Box::leak(Box::new([
                ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector:4317"),
                (name, value),
            ]));
            let error = settings(env(pairs)).expect_err("must be rejected");
            let message = format!("{error:#}");
            assert!(
                message.contains(name) && message.contains(value),
                "{message}"
            );
            assert!(message.contains("gRPC"), "{message}");
        }
        // grpc, in any case, and no protocol at all, are fine.
        for value in ["grpc", "GRPC"] {
            let pairs: &'static [(&'static str, &'static str)] = Box::leak(Box::new([
                ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector:4317"),
                ("OTEL_EXPORTER_OTLP_PROTOCOL", value),
            ]));
            assert!(settings(env(pairs)).unwrap().is_some());
        }
        // Without an endpoint push is off, so the protocol does not matter.
        assert_eq!(
            settings(env(&[("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")])).unwrap(),
            None
        );
    }

    #[test]
    fn an_unreadable_ca_certificate_stops_startup() {
        let unreadable = OtlpSettings {
            endpoint: "https://collector:4317".to_owned(),
            https: true,
            certificate: Some("/nonexistent/ca.pem".into()),
        };
        let error = exporter(&unreadable).expect_err("missing CA file");
        assert!(
            format!("{error:#}").contains("/nonexistent/ca.pem"),
            "{error:#}"
        );
    }

    struct FixedDetector(Vec<KeyValue>);

    impl ResourceDetector for FixedDetector {
        fn detect(&self) -> Resource {
            Resource::builder_empty()
                .with_attributes(self.0.clone())
                .build()
        }
    }

    fn attribute(resource: &Resource, key: &str) -> Option<String> {
        resource
            .get(&opentelemetry::Key::new(key.to_owned()))
            .map(|value| value.as_str().into_owned())
    }

    #[test]
    fn the_resource_defaults_then_detectors_then_otel_service_name() {
        let none: [Box<dyn ResourceDetector>; 0] = [];
        let defaults = resource(None, &none);
        assert_eq!(
            attribute(&defaults, "service.name").as_deref(),
            Some("agentdesktop-controller")
        );
        assert_eq!(
            attribute(&defaults, "service.version").as_deref(),
            Some(agentdesktop_core::VERSION)
        );

        // OTEL_RESOURCE_ATTRIBUTES (a detector) replaces the default name...
        let detectors: [Box<dyn ResourceDetector>; 1] = [Box::new(FixedDetector(vec![
            KeyValue::new("service.name", "from-attributes"),
            KeyValue::new("deployment.environment.name", "prod"),
        ]))];
        let detected = resource(None, &detectors);
        assert_eq!(
            attribute(&detected, "service.name").as_deref(),
            Some("from-attributes")
        );
        assert_eq!(
            attribute(&detected, "deployment.environment.name").as_deref(),
            Some("prod")
        );
        assert!(attribute(&detected, "service.version").is_some());

        // ...and OTEL_SERVICE_NAME replaces both.
        let named = resource(Some("from-service-name".to_owned()), &detectors);
        assert_eq!(
            attribute(&named, "service.name").as_deref(),
            Some("from-service-name")
        );
        // An empty OTEL_SERVICE_NAME is ignored.
        let empty = resource(Some(String::new()), &detectors);
        assert_eq!(
            attribute(&empty, "service.name").as_deref(),
            Some("from-attributes")
        );
    }
}
