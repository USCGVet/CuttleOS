//! Enterprise `#![no_std]` OpenMetrics / Prometheus and structured JSON
//! observability telemetry for Cuttle OS.
//!
//! All renderers write into caller-supplied byte slices and fail closed with
//! [`MetricsError::BufferTooSmall`] instead of silently truncating output.

/// Content-Type header value for OpenMetrics / Prometheus text exposition.
pub const PROMETHEUS_CONTENT_TYPE: &[u8] = b"text/plain; version=0.0.4; charset=utf-8";
/// Content-Type header value for structured JSON telemetry responses.
pub const JSON_CONTENT_TYPE: &[u8] = b"application/json";

/// Error returned when a telemetry buffer cannot fit the full serialized output.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MetricsError {
    /// Output slice is too small; rendering aborted without silent truncation.
    BufferTooSmall,
}

/// Fixed-size `no_std` counter and gauge snapshot covering Cuttle OS networking,
/// TLS, HTTP, Auth/RBAC, SQL, VFS, storage, and memory/SMP subsystems.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct KernelMetrics {
    /// Currently active TCP connection slots.
    pub tcp_active_slots: u64,
    /// Configured maximum TCP connection slot capacity.
    pub tcp_max_slots: u64,
    /// Peak concurrent active TCP slots observed since boot.
    pub tcp_peak_slots: u64,
    /// Total TCP connections accepted.
    pub tcp_connections_accepted: u64,
    /// Total TCP connections closed or reclaimed.
    pub tcp_connections_closed: u64,
    /// Total half-open or idle TCP slots evicted under pressure or timeout.
    pub tcp_slots_evicted: u64,
    /// Total inbound TCP SYNs dropped by the per-IP token-bucket rate limiter.
    pub tcp_syn_rate_limited: u64,
    /// Total inbound TCP SYNs dropped by the per-IP concurrent connection cap.
    pub tcp_conn_cap_rejected: u64,
    /// Total stateless HMAC-SHA256 SYN cookies transmitted.
    pub tcp_syn_cookies_sent: u64,
    /// Total stateless SYN cookie handshakes promoted to `Established`.
    pub tcp_syn_cookies_accepted: u64,
    /// Total TCP RTO retransmissions / timeout actions.
    pub tcp_rto_retransmits: u64,
    /// Total RFC 5681 3-duplicate-ACK fast retransmissions.
    pub tcp_fast_retransmits: u64,
    /// Total out-of-order TCP segments coalesced into stream order.
    pub tcp_ooo_reassembled: u64,

    /// Total inbound IPv4 packets accepted past L3 validation.
    pub ipv4_rx_packets: u64,
    /// Total outbound IPv4 packets transmitted.
    pub ipv4_tx_packets: u64,
    /// Total inbound IPv6 packets accepted past L3 validation.
    pub ipv6_rx_packets: u64,
    /// Total outbound IPv6 packets transmitted.
    pub ipv6_tx_packets: u64,
    /// Total ICMPv6 Echo Replies transmitted.
    pub ipv6_icmp_echos: u64,
    /// Total ICMPv6 Neighbor Advertisements transmitted.
    pub ipv6_ndp_replies: u64,
    /// Total validated ICMPv6 Router Advertisements accepted.
    pub ipv6_ra_accepted: u64,
    /// Total IPv4 packets dropped/rejected by firewall or lockdown.
    pub fw4_drops: u64,
    /// Total IPv6 packets dropped/rejected by firewall or lockdown.
    pub fw6_drops: u64,

    /// Currently active TLS 1.3 sessions on port 443.
    pub tls_active_sessions: u64,
    /// Maximum concurrent TLS 1.3 sessions allowed.
    pub tls_max_sessions: u64,
    /// Total TLS 1.3 sessions started since boot.
    pub tls_handshakes_started: u64,
    /// Total TLS 1.3 session setup/handshake failures.
    pub tls_handshakes_failed: u64,
    /// Total TLS 1.3 sessions refused due to 512 KiB kernel heap reserve headroom.
    pub tls_oom_rejected: u64,
    /// Total TLS 1.3 sessions refused due to reaching `tls_max_sessions`.
    pub tls_cap_rejected: u64,

    /// Total HTTP/HTTPS requests handled.
    pub http_requests_total: u64,
    /// Total HTTP 2xx responses emitted.
    pub http_responses_2xx: u64,
    /// Total HTTP 4xx responses emitted.
    pub http_responses_4xx: u64,
    /// Total HTTP 5xx responses emitted.
    pub http_responses_5xx: u64,
    /// Total HTTP request payload/framing bytes processed.
    pub http_bytes_rx: u64,
    /// Total HTTP response bytes emitted.
    pub http_bytes_tx: u64,

    /// Total successful session logins.
    pub auth_login_ok: u64,
    /// Total failed authentication attempts.
    pub auth_login_fail: u64,
    /// Total authentication brute-force lockouts triggered.
    pub auth_lockouts: u64,
    /// Total unauthenticated requests rejected (`401`).
    pub auth_unauth_rejected: u64,
    /// Total requests rejected by RBAC/role policy (`403`/`503`).
    pub rbac_denied: u64,

    /// Total SQL read-only queries dispatched over HTTP/UDP.
    pub sql_queries: u64,
    /// Total SQL mutations dispatched over HTTP/UDP/Triad.
    pub sql_mutations: u64,
    /// Total SQL execution or validation errors.
    pub sql_errors: u64,

    /// Total VFS read operations served.
    pub vfs_reads: u64,
    /// Total VFS write/delete operations served.
    pub vfs_writes: u64,
    /// Total VFS permission or policy denials.
    pub vfs_perm_denied: u64,

    /// Total storage read operations.
    pub storage_reads: u64,
    /// Total storage write/commit operations.
    pub storage_writes: u64,
    /// Total durable storage flushes/commits recorded.
    pub storage_flushes: u64,
    /// Total storage I/O or integrity faults observed.
    pub storage_faults: u64,

    /// Current kernel heap bytes allocated.
    pub heap_used_bytes: u64,
    /// Current kernel heap bytes free above emergency reserve.
    pub heap_free_bytes: u64,
    /// Kernel emergency heap reserve in bytes (default `524288`).
    pub heap_reserve_bytes: u64,
    /// Total kernel heap allocation failures.
    pub alloc_failures: u64,
    /// Number of online SMP CPUs.
    pub cpus_online: u64,
    /// Total SMP IRQ wakeups observed.
    pub smp_irq_wakeups: u64,
    /// Total SMP IPI doorbells observed.
    pub smp_ipi_doorbells: u64,
    /// Current network timer tick counter.
    pub timer_ticks: u64,
    /// Durable node boot counter.
    pub boot_count: u64,
}

impl KernelMetrics {
    /// Construct a zeroed metrics struct with default `512 KiB` heap reserve.
    pub const fn new() -> Self {
        Self {
            tcp_active_slots: 0,
            tcp_max_slots: 0,
            tcp_peak_slots: 0,
            tcp_connections_accepted: 0,
            tcp_connections_closed: 0,
            tcp_slots_evicted: 0,
            tcp_syn_rate_limited: 0,
            tcp_conn_cap_rejected: 0,
            tcp_syn_cookies_sent: 0,
            tcp_syn_cookies_accepted: 0,
            tcp_rto_retransmits: 0,
            tcp_fast_retransmits: 0,
            tcp_ooo_reassembled: 0,
            ipv4_rx_packets: 0,
            ipv4_tx_packets: 0,
            ipv6_rx_packets: 0,
            ipv6_tx_packets: 0,
            ipv6_icmp_echos: 0,
            ipv6_ndp_replies: 0,
            ipv6_ra_accepted: 0,
            fw4_drops: 0,
            fw6_drops: 0,
            tls_active_sessions: 0,
            tls_max_sessions: 0,
            tls_handshakes_started: 0,
            tls_handshakes_failed: 0,
            tls_oom_rejected: 0,
            tls_cap_rejected: 0,
            http_requests_total: 0,
            http_responses_2xx: 0,
            http_responses_4xx: 0,
            http_responses_5xx: 0,
            http_bytes_rx: 0,
            http_bytes_tx: 0,
            auth_login_ok: 0,
            auth_login_fail: 0,
            auth_lockouts: 0,
            auth_unauth_rejected: 0,
            rbac_denied: 0,
            sql_queries: 0,
            sql_mutations: 0,
            sql_errors: 0,
            vfs_reads: 0,
            vfs_writes: 0,
            vfs_perm_denied: 0,
            storage_reads: 0,
            storage_writes: 0,
            storage_flushes: 0,
            storage_faults: 0,
            heap_used_bytes: 0,
            heap_free_bytes: 0,
            heap_reserve_bytes: 512 * 1024,
            alloc_failures: 0,
            cpus_online: 1,
            smp_irq_wakeups: 0,
            smp_ipi_doorbells: 0,
            timer_ticks: 0,
            boot_count: 0,
        }
    }

    /// Render all telemetry counters and gauges in OpenMetrics / Prometheus text
    /// exposition format into `out`.
    ///
    /// Returns [`MetricsError::BufferTooSmall`] if `out` cannot hold the complete
    /// exposition including `# EOF\n` (never silently truncates).
    pub fn render_prometheus(&self, out: &mut [u8]) -> Result<usize, MetricsError> {
        let mut w = BufWriter::new(out);

        w.metric_gauge("cuttle_tcp_active_slots", "Active concurrent TCP slots", self.tcp_active_slots)?;
        w.metric_gauge("cuttle_tcp_max_slots", "Configured maximum TCP slot capacity", self.tcp_max_slots)?;
        w.metric_gauge("cuttle_tcp_peak_slots", "Peak concurrent TCP slots observed", self.tcp_peak_slots)?;
        w.metric_counter("cuttle_tcp_connections_accepted_total", "Total TCP connections accepted", self.tcp_connections_accepted)?;
        w.metric_counter("cuttle_tcp_connections_closed_total", "Total TCP connections closed", self.tcp_connections_closed)?;
        w.metric_counter("cuttle_tcp_slots_evicted_total", "Total TCP slots reclaimed or evicted", self.tcp_slots_evicted)?;
        w.metric_counter("cuttle_tcp_syn_rate_limited_total", "Total TCP SYNs dropped by per-IP rate limiter", self.tcp_syn_rate_limited)?;
        w.metric_counter("cuttle_tcp_conn_cap_rejected_total", "Total TCP SYNs dropped by per-IP connection cap", self.tcp_conn_cap_rejected)?;
        w.metric_counter("cuttle_tcp_syn_cookies_sent_total", "Total stateless SYN cookies sent", self.tcp_syn_cookies_sent)?;
        w.metric_counter("cuttle_tcp_syn_cookies_accepted_total", "Total stateless SYN cookies accepted", self.tcp_syn_cookies_accepted)?;
        w.metric_counter("cuttle_tcp_rto_retransmits_total", "Total TCP RTO retransmit or timeout actions", self.tcp_rto_retransmits)?;
        w.metric_counter("cuttle_tcp_fast_retransmits_total", "Total TCP 3-dup-ACK fast retransmits", self.tcp_fast_retransmits)?;
        w.metric_counter("cuttle_tcp_ooo_reassembled_total", "Total out-of-order TCP segments coalesced", self.tcp_ooo_reassembled)?;

        w.metric_counter("cuttle_ipv4_rx_packets_total", "Total inbound IPv4 packets accepted", self.ipv4_rx_packets)?;
        w.metric_counter("cuttle_ipv4_tx_packets_total", "Total outbound IPv4 packets transmitted", self.ipv4_tx_packets)?;
        w.metric_counter("cuttle_ipv6_rx_packets_total", "Total inbound IPv6 packets accepted", self.ipv6_rx_packets)?;
        w.metric_counter("cuttle_ipv6_tx_packets_total", "Total outbound IPv6 packets transmitted", self.ipv6_tx_packets)?;
        w.metric_counter("cuttle_ipv6_icmp_echos_total", "Total ICMPv6 echo replies transmitted", self.ipv6_icmp_echos)?;
        w.metric_counter("cuttle_ipv6_ndp_replies_total", "Total NDP neighbor advertisements transmitted", self.ipv6_ndp_replies)?;
        w.metric_counter("cuttle_ipv6_ra_accepted_total", "Total validated ICMPv6 router advertisements accepted", self.ipv6_ra_accepted)?;
        w.metric_counter("cuttle_fw4_drops_total", "Total IPv4 packets dropped by firewall or lockdown", self.fw4_drops)?;
        w.metric_counter("cuttle_fw6_drops_total", "Total IPv6 packets dropped by firewall or lockdown", self.fw6_drops)?;

        w.metric_gauge("cuttle_tls_active_sessions", "Active TLS 1.3 sessions", self.tls_active_sessions)?;
        w.metric_gauge("cuttle_tls_max_sessions", "Maximum concurrent TLS 1.3 sessions", self.tls_max_sessions)?;
        w.metric_counter("cuttle_tls_handshakes_started_total", "Total TLS 1.3 sessions started", self.tls_handshakes_started)?;
        w.metric_counter("cuttle_tls_handshakes_failed_total", "Total TLS 1.3 handshake failures", self.tls_handshakes_failed)?;
        w.metric_counter("cuttle_tls_oom_rejected_total", "Total TLS sessions refused due to heap reserve headroom", self.tls_oom_rejected)?;
        w.metric_counter("cuttle_tls_cap_rejected_total", "Total TLS sessions refused due to session cap", self.tls_cap_rejected)?;

        w.metric_counter("cuttle_http_requests_total", "Total HTTP and HTTPS requests handled", self.http_requests_total)?;
        w.metric_counter("cuttle_http_responses_2xx_total", "Total HTTP 2xx responses", self.http_responses_2xx)?;
        w.metric_counter("cuttle_http_responses_4xx_total", "Total HTTP 4xx responses", self.http_responses_4xx)?;
        w.metric_counter("cuttle_http_responses_5xx_total", "Total HTTP 5xx responses", self.http_responses_5xx)?;
        w.metric_counter("cuttle_http_bytes_rx_total", "Total HTTP request bytes processed", self.http_bytes_rx)?;
        w.metric_counter("cuttle_http_bytes_tx_total", "Total HTTP response bytes transmitted", self.http_bytes_tx)?;

        w.metric_counter("cuttle_auth_login_ok_total", "Total successful logins", self.auth_login_ok)?;
        w.metric_counter("cuttle_auth_login_fail_total", "Total failed authentication attempts", self.auth_login_fail)?;
        w.metric_counter("cuttle_auth_lockouts_total", "Total authentication lockouts", self.auth_lockouts)?;
        w.metric_counter("cuttle_auth_unauth_rejected_total", "Total unauthenticated requests rejected", self.auth_unauth_rejected)?;
        w.metric_counter("cuttle_rbac_denied_total", "Total requests denied by RBAC or role policy", self.rbac_denied)?;

        w.metric_counter("cuttle_sql_queries_total", "Total SQL read queries executed", self.sql_queries)?;
        w.metric_counter("cuttle_sql_mutations_total", "Total SQL mutations executed", self.sql_mutations)?;
        w.metric_counter("cuttle_sql_errors_total", "Total SQL errors", self.sql_errors)?;

        w.metric_counter("cuttle_vfs_reads_total", "Total VFS reads served", self.vfs_reads)?;
        w.metric_counter("cuttle_vfs_writes_total", "Total VFS writes and deletes served", self.vfs_writes)?;
        w.metric_counter("cuttle_vfs_perm_denied_total", "Total VFS permission or policy denials", self.vfs_perm_denied)?;

        w.metric_counter("cuttle_storage_reads_total", "Total storage read operations", self.storage_reads)?;
        w.metric_counter("cuttle_storage_writes_total", "Total storage write operations", self.storage_writes)?;
        w.metric_counter("cuttle_storage_flushes_total", "Total durable storage commits", self.storage_flushes)?;
        w.metric_counter("cuttle_storage_faults_total", "Total storage integrity or I/O faults", self.storage_faults)?;

        w.metric_gauge("cuttle_heap_used_bytes", "Kernel heap bytes allocated", self.heap_used_bytes)?;
        w.metric_gauge("cuttle_heap_free_bytes", "Kernel heap bytes free", self.heap_free_bytes)?;
        w.metric_gauge("cuttle_heap_reserve_bytes", "Kernel emergency heap reserve in bytes", self.heap_reserve_bytes)?;
        w.metric_counter("cuttle_alloc_failures_total", "Kernel heap allocation failures", self.alloc_failures)?;
        w.metric_gauge("cuttle_smp_cpus_online", "Online SMP logical CPUs", self.cpus_online)?;
        w.metric_counter("cuttle_smp_irq_wakeups_total", "SMP timer and IPI IRQ wakeups", self.smp_irq_wakeups)?;
        w.metric_counter("cuttle_smp_ipi_doorbells_total", "SMP IPI doorbells transmitted", self.smp_ipi_doorbells)?;
        w.metric_gauge("cuttle_timer_ticks", "Network timer ticks elapsed", self.timer_ticks)?;
        w.metric_gauge("cuttle_boot_count", "Durable node boot generation counter", self.boot_count)?;

        w.write_bytes(b"# EOF\n")?;
        Ok(w.len())
    }
}

/// Structured readiness & subsystem health snapshot serialized by `/readyz`,
/// `/healthz?format=json`, and `/status?format=json`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ReadinessSnapshot<'a> {
    /// Overall readiness (`true` -> HTTP `200`, `false` -> HTTP `503`).
    pub ready: bool,
    /// Active appliance node role (`"full"`, `"wfe"`, `"sql"`, `"shell"`).
    pub role: &'a str,
    /// Whether device/durable provisioning keys are installed.
    pub provisioned: bool,
    /// Whether durable storage is healthy and not in lockdown.
    pub storage_ok: bool,
    /// Whether kernel heap headroom above the 512 KiB reserve is healthy.
    pub mem_headroom_ok: bool,
    /// Whether TLS 1.3 (`:443`) is enabled.
    pub tls_enabled: bool,
    /// Whether dual-stack IPv6 services (`:80`, `:443`, `:8080`, `:8081`) are enabled.
    pub ipv6_enabled: bool,
    /// Active Triad TMR quorum count (`0..=3`).
    pub quorum: u8,
    /// Currently active TCP connection slots.
    pub active_tcp_slots: usize,
    /// Maximum configured TCP connection slots.
    pub max_tcp_slots: usize,
    /// Currently active TLS 1.3 sessions.
    pub active_tls_sessions: usize,
    /// Maximum allowed concurrent TLS 1.3 sessions.
    pub max_tls_sessions: usize,
    /// Durable node boot count.
    pub boots: u64,
}

/// Render a structured JSON readiness response for `GET /readyz` into `out` without truncation.
pub fn render_readyz_json(
    snap: &ReadinessSnapshot<'_>,
    out: &mut [u8],
) -> Result<usize, MetricsError> {
    let mut w = BufWriter::new(out);
    w.write_bytes(b"{\"ready\":")?;
    w.write_bool(snap.ready)?;
    w.write_bytes(b",\"status\":\"")?;
    w.write_bytes(if snap.ready { b"ok" } else { b"not_ready" })?;
    w.write_bytes(b"\",\"role\":\"")?;
    w.write_json_escaped(snap.role.as_bytes())?;
    w.write_bytes(b"\",\"boots\":")?;
    w.write_u64(snap.boots)?;
    w.write_bytes(b",\"subsystems\":{\"provisioned\":")?;
    w.write_bool(snap.provisioned)?;
    w.write_bytes(b",\"storage_ok\":")?;
    w.write_bool(snap.storage_ok)?;
    w.write_bytes(b",\"mem_headroom_ok\":")?;
    w.write_bool(snap.mem_headroom_ok)?;
    w.write_bytes(b",\"tls_enabled\":")?;
    w.write_bool(snap.tls_enabled)?;
    w.write_bytes(b",\"ipv6_enabled\":")?;
    w.write_bool(snap.ipv6_enabled)?;
    w.write_bytes(b",\"quorum\":")?;
    w.write_u64(snap.quorum as u64)?;
    w.write_bytes(b"},\"capacity\":{\"tcp_active\":")?;
    w.write_u64(snap.active_tcp_slots as u64)?;
    w.write_bytes(b",\"tcp_max\":")?;
    w.write_u64(snap.max_tcp_slots as u64)?;
    w.write_bytes(b",\"tls_active\":")?;
    w.write_u64(snap.active_tls_sessions as u64)?;
    w.write_bytes(b",\"tls_max\":")?;
    w.write_u64(snap.max_tls_sessions as u64)?;
    w.write_bytes(b"}}\n")?;
    Ok(w.len())
}

/// Render a structured JSON health/status response for `GET /status?format=json`
/// or `GET /healthz?format=json` (or `Accept: application/json`) into `out`.
pub fn render_status_json(
    snap: &ReadinessSnapshot<'_>,
    metrics: &KernelMetrics,
    out: &mut [u8],
) -> Result<usize, MetricsError> {
    let mut w = BufWriter::new(out);
    w.write_bytes(b"{\"status\":\"")?;
    w.write_bytes(if snap.ready { b"ok" } else { b"degraded" })?;
    w.write_bytes(b"\",\"ready\":")?;
    w.write_bool(snap.ready)?;
    w.write_bytes(b",\"role\":\"")?;
    w.write_json_escaped(snap.role.as_bytes())?;
    w.write_bytes(b"\",\"boots\":")?;
    w.write_u64(snap.boots)?;
    w.write_bytes(b",\"provisioned\":")?;
    w.write_bool(snap.provisioned)?;
    w.write_bytes(b",\"storage_ok\":")?;
    w.write_bool(snap.storage_ok)?;
    w.write_bytes(b",\"mem_headroom_ok\":")?;
    w.write_bool(snap.mem_headroom_ok)?;
    w.write_bytes(b",\"tls_enabled\":")?;
    w.write_bool(snap.tls_enabled)?;
    w.write_bytes(b",\"ipv6_enabled\":")?;
    w.write_bool(snap.ipv6_enabled)?;
    w.write_bytes(b",\"quorum\":")?;
    w.write_u64(snap.quorum as u64)?;
    w.write_bytes(b",\"tcp\":{\"active\":")?;
    w.write_u64(snap.active_tcp_slots as u64)?;
    w.write_bytes(b",\"max\":")?;
    w.write_u64(snap.max_tcp_slots as u64)?;
    w.write_bytes(b",\"peak\":")?;
    w.write_u64(metrics.tcp_peak_slots)?;
    w.write_bytes(b",\"syn_rate_limited\":")?;
    w.write_u64(metrics.tcp_syn_rate_limited)?;
    w.write_bytes(b",\"conn_cap_rejected\":")?;
    w.write_u64(metrics.tcp_conn_cap_rejected)?;
    w.write_bytes(b"},\"tls\":{\"active\":")?;
    w.write_u64(snap.active_tls_sessions as u64)?;
    w.write_bytes(b",\"max\":")?;
    w.write_u64(snap.max_tls_sessions as u64)?;
    w.write_bytes(b",\"started\":")?;
    w.write_u64(metrics.tls_handshakes_started)?;
    w.write_bytes(b",\"oom_rejected\":")?;
    w.write_u64(metrics.tls_oom_rejected)?;
    w.write_bytes(b"},\"ipv6\":{\"rx\":")?;
    w.write_u64(metrics.ipv6_rx_packets)?;
    w.write_bytes(b",\"tx\":")?;
    w.write_u64(metrics.ipv6_tx_packets)?;
    w.write_bytes(b",\"fw6_drops\":")?;
    w.write_u64(metrics.fw6_drops)?;
    w.write_bytes(b"},\"memory\":{\"heap_used\":")?;
    w.write_u64(metrics.heap_used_bytes)?;
    w.write_bytes(b",\"heap_free\":")?;
    w.write_u64(metrics.heap_free_bytes)?;
    w.write_bytes(b",\"alloc_failures\":")?;
    w.write_u64(metrics.alloc_failures)?;
    w.write_bytes(b"},\"smp\":{\"cpus_online\":")?;
    w.write_u64(metrics.cpus_online)?;
    w.write_bytes(b"}}\n")?;
    Ok(w.len())
}

struct BufWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> BufWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn len(&self) -> usize {
        self.pos
    }

    fn write_bytes(&mut self, data: &[u8]) -> Result<(), MetricsError> {
        let Some(end) = self.pos.checked_add(data.len()) else {
            return Err(MetricsError::BufferTooSmall);
        };
        if end > self.buf.len() {
            return Err(MetricsError::BufferTooSmall);
        }
        self.buf[self.pos..end].copy_from_slice(data);
        self.pos = end;
        Ok(())
    }

    fn write_bool(&mut self, v: bool) -> Result<(), MetricsError> {
        self.write_bytes(if v { b"true" } else { b"false" })
    }

    fn write_u64(&mut self, mut v: u64) -> Result<(), MetricsError> {
        if v == 0 {
            return self.write_bytes(b"0");
        }
        let mut tmp = [0u8; 20];
        let mut n = 0usize;
        while v > 0 && n < tmp.len() {
            tmp[n] = b'0' + (v % 10) as u8;
            v /= 10;
            n += 1;
        }
        let mut rev = [0u8; 20];
        let mut i = 0usize;
        while i < n {
            rev[i] = tmp[n - 1 - i];
            i += 1;
        }
        self.write_bytes(&rev[..n])
    }

    fn write_json_escaped(&mut self, raw: &[u8]) -> Result<(), MetricsError> {
        let mut i = 0usize;
        while i < raw.len() {
            let b = raw[i];
            match b {
                b'"' => self.write_bytes(b"\\\"")?,
                b'\\' => self.write_bytes(b"\\\\")?,
                b'\n' => self.write_bytes(b"\\n")?,
                b'\r' => self.write_bytes(b"\\r")?,
                b'\t' => self.write_bytes(b"\\t")?,
                0x20..=0x7e => self.write_bytes(&[b])?,
                _ => self.write_bytes(b"?")?,
            }
            i += 1;
        }
        Ok(())
    }

    fn metric_gauge(
        &mut self,
        name: &str,
        help: &str,
        val: u64,
    ) -> Result<(), MetricsError> {
        self.write_bytes(b"# HELP ")?;
        self.write_bytes(name.as_bytes())?;
        self.write_bytes(b" ")?;
        self.write_bytes(help.as_bytes())?;
        self.write_bytes(b"\n# TYPE ")?;
        self.write_bytes(name.as_bytes())?;
        self.write_bytes(b" gauge\n")?;
        self.write_bytes(name.as_bytes())?;
        self.write_bytes(b" ")?;
        self.write_u64(val)?;
        self.write_bytes(b"\n")
    }

    fn metric_counter(
        &mut self,
        name: &str,
        help: &str,
        val: u64,
    ) -> Result<(), MetricsError> {
        self.write_bytes(b"# HELP ")?;
        self.write_bytes(name.as_bytes())?;
        self.write_bytes(b" ")?;
        self.write_bytes(help.as_bytes())?;
        self.write_bytes(b"\n# TYPE ")?;
        self.write_bytes(name.as_bytes())?;
        self.write_bytes(b" counter\n")?;
        self.write_bytes(name.as_bytes())?;
        self.write_bytes(b" ")?;
        self.write_u64(val)?;
        self.write_bytes(b"\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prometheus_render_is_openmetrics_valid_and_never_truncates() {
        let mut m = KernelMetrics::new();
        m.tcp_active_slots = 12;
        m.tcp_max_slots = 64;
        m.tls_handshakes_started = 7;
        m.auth_unauth_rejected = 3;
        m.sql_queries = 42;
        m.storage_faults = 1;
        m.cpus_online = 4;
        m.boot_count = 9;

        let mut buf = alloc::vec![0u8; 16_384];
        let n = m.render_prometheus(&mut buf).unwrap();
        let text = core::str::from_utf8(&buf[..n]).unwrap();
        assert!(text.contains("# TYPE cuttle_tcp_active_slots gauge\ncuttle_tcp_active_slots 12\n"));
        assert!(text.contains("# TYPE cuttle_tcp_max_slots gauge\ncuttle_tcp_max_slots 64\n"));
        assert!(text.contains("cuttle_tls_handshakes_started_total 7\n"));
        assert!(text.contains("cuttle_auth_unauth_rejected_total 3\n"));
        assert!(text.contains("cuttle_sql_queries_total 42\n"));
        assert!(text.contains("cuttle_storage_faults_total 1\n"));
        assert!(text.contains("cuttle_smp_cpus_online 4\n"));
        assert!(text.ends_with("# EOF\n"));

        // Exact buffer fits; 1 byte smaller MUST return BufferTooSmall (zero silent truncation).
        let mut exact = alloc::vec![0u8; n];
        assert_eq!(m.render_prometheus(&mut exact), Ok(n));
        let mut too_small = alloc::vec![0u8; n - 1];
        assert_eq!(
            m.render_prometheus(&mut too_small),
            Err(MetricsError::BufferTooSmall)
        );
        let mut empty = [];
        assert_eq!(
            m.render_prometheus(&mut empty),
            Err(MetricsError::BufferTooSmall)
        );
    }

    #[test]
    fn readyz_and_status_json_render_and_reject_short_buffers() {
        let snap = ReadinessSnapshot {
            ready: true,
            role: "full",
            provisioned: true,
            storage_ok: true,
            mem_headroom_ok: true,
            tls_enabled: true,
            ipv6_enabled: true,
            quorum: 3,
            active_tcp_slots: 5,
            max_tcp_slots: 64,
            active_tls_sessions: 2,
            max_tls_sessions: 32,
            boots: 11,
        };
        let mut m = KernelMetrics::new();
        m.ipv6_rx_packets = 19;
        m.heap_used_bytes = 4096;
        m.cpus_online = 4;

        let mut rbuf = [0u8; 512];
        let rn = render_readyz_json(&snap, &mut rbuf).unwrap();
        let rs = core::str::from_utf8(&rbuf[..rn]).unwrap();
        assert!(rs.starts_with("{\"ready\":true,\"status\":\"ok\",\"role\":\"full\",\"boots\":11"));
        assert!(rs.contains("\"ipv6_enabled\":true"));
        assert!(rs.contains("\"tcp_max\":64"));
        assert!(rs.ends_with("}\n"));

        let mut rshort = alloc::vec![0u8; rn - 1];
        assert_eq!(
            render_readyz_json(&snap, &mut rshort),
            Err(MetricsError::BufferTooSmall)
        );

        let mut sbuf = [0u8; 1024];
        let sn = render_status_json(&snap, &m, &mut sbuf).unwrap();
        let ss = core::str::from_utf8(&sbuf[..sn]).unwrap();
        assert!(ss.contains("\"status\":\"ok\""));
        assert!(ss.contains("\"rx\":19"));
        assert!(ss.contains("\"heap_used\":4096"));
        assert!(ss.ends_with("}\n"));

        let mut sshort = alloc::vec![0u8; sn - 1];
        assert_eq!(
            render_status_json(&snap, &m, &mut sshort),
            Err(MetricsError::BufferTooSmall)
        );
    }
}
