use acheck_leg_network::*;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener};
use std::time::Duration;
use transport::{Family, HttpClient, MockTransport};

fn client(m: MockTransport) -> HttpClient<MockTransport> {
    let mut c = HttpClient::new(m);
    c.retry_sleep = Duration::ZERO;
    c
}
#[test]
fn provider_registry_counts() {
    assert_eq!(providers::PROVIDERS.len(), 35);
    assert_eq!(providers::enabled_providers().len(), 34);
    assert_eq!(providers::V6_PROVIDER_KEYS.len(), 26);
    let v4: IpAddr = "8.8.8.8".parse().unwrap();
    let v6: IpAddr = "2606:4700:4700::1111".parse().unwrap();
    assert_eq!(providers::providers_for(v4).len(), 34);
    assert_eq!(providers::providers_for(v6).len(), 26);
    // disabled ipapi: no URL, check does no fetch
    let def = providers::PROVIDERS
        .iter()
        .find(|d| d.key == "ipapi")
        .unwrap();
    assert!(!def.enabled && def.urls.is_empty());
    let c = client(MockTransport::new());
    let ctx = providers::Ctx {
        client: &c,
        lang: acheck_i18n::Lang::En,
        deadline: None,
    };
    assert_eq!(providers::check_one(&ctx, def, v4)["ok"], false);
    assert!(c.inner.seen_urls().is_empty());
}
#[test]
fn provider_urls_and_parse_mock() {
    let ip: IpAddr = "8.8.8.8".parse().unwrap();
    // audit3 P-11 floors: mock lists must be plausibly sized.
    let tor_body = (0..12).map(|i| format!("8.8.8.{i}\n")).collect::<String>();
    let spam_body = (0..60)
        .map(|i| format!("8.8.{i}.0/24 ; SBL{i}\n"))
        .collect::<String>();
    let m = MockTransport::new()
        .route("https://ipwho.is/8.8.8.8", 200, r#"{"success":true,"country_code":"US","city":"Ashburn","connection":{"asn":15169,"isp":"Google"}}"#)
        .route("https://api.stopforumspam.org/api?ip=8.8.8.8&json", 200, r#"{"success":1,"ip":{"appears":1,"frequency":3,"confidence":90}}"#)
        .route("https://scamalytics.com/ip/8.8.8.8", 200, "<div>Fraud Score: 85 high risk</div>")
        .route("https://api.blocklist.de/api.php?ip=8.8.8.8", 200, "attacks: 2\n")
        .route("https://check.torproject.org/torbulkexitlist", 200, &tor_body)
        .route("https://www.spamhaus.org/drop/drop.txt", 200, &spam_body);
    let c = client(m);
    let ctx = providers::Ctx {
        client: &c,
        lang: acheck_i18n::Lang::En,
        deadline: None,
    };
    let get = |k: &str| {
        providers::check_one(
            &ctx,
            providers::PROVIDERS.iter().find(|d| d.key == k).unwrap(),
            ip,
        )
    };
    assert_eq!(get("ipwhois")["country_code"], "US");
    assert_eq!(get("stopforumspam")["appears"], 1);
    assert_eq!(get("scamalytics")["fraud_score"], 85);
    // Unicode lowercase expansion (İ) before the score must not shift offsets
    let m2 = MockTransport::new().route(
        "https://scamalytics.com/ip/8.8.8.8",
        200,
        "İİİ {\"score\": \"42\", \"type\": \"fraud\"}",
    );
    let c2 = client(m2);
    let ctx2 = providers::Ctx {
        client: &c2,
        lang: acheck_i18n::Lang::En,
        deadline: None,
    };
    let def = providers::PROVIDERS
        .iter()
        .find(|d| d.key == "scamalytics")
        .unwrap();
    assert_eq!(providers::check_one(&ctx2, def, ip)["fraud_score"], 42);
    assert_eq!(get("blocklistde")["attacks"], 2);
    assert_eq!(get("tor_exit")["is_tor_exit"], true);
    assert_eq!(get("spamhaus")["listed"], true);
    // every fetched URL is a baseline endpoint (no new egress)
    let mut seen = c.inner.seen_urls();
    seen.sort();
    seen.dedup();
    assert_eq!(
        seen,
        vec![
            "https://api.blocklist.de/api.php?ip=8.8.8.8",
            "https://api.stopforumspam.org/api?ip=8.8.8.8&json",
            "https://check.torproject.org/torbulkexitlist",
            "https://ipwho.is/8.8.8.8",
            "https://scamalytics.com/ip/8.8.8.8",
            "https://www.spamhaus.org/drop/drop.txt",
        ]
    );
}
#[test]
fn egress_dual_stack_mock() {
    let m = MockTransport::new()
        .route("https://api4.ipify.org?format=json", 500, "boom")
        .route(
            "https://4.ipw.cn/api/ip/myip?json",
            200,
            r#"{"ip":"203.0.113.9"}"#,
        )
        .route(
            "https://api6.ipify.org/?format=json",
            200,
            r#"{"ip":"2606:4700:4700::1111"}"#,
        );
    // 203.0.113.0/24 is documentation: rejected, falls through; add next source
    let m = m.route("https://ipv4.icanhazip.com", 200, "8.8.4.4\n");
    let c = std::sync::Arc::new(client(m));
    assert_eq!(
        egress::get_egress_ip(&c, None),
        Some("8.8.4.4".parse().unwrap())
    );
    assert_eq!(
        egress::get_egress_ip6(&c, None),
        Some("2606:4700:4700::1111".parse().unwrap())
    );
    assert!(egress::parse_egress_body("192.168.1.1", false).is_none());
    assert!(egress::parse_egress_body("fe80::1%eth0", true).is_none());
}
#[test]
fn streaming_18_mock() {
    assert_eq!(streaming::SERVICES.len(), 18);
    let mut m = MockTransport::new();
    for svc in streaming::SERVICES {
        let body = if svc.key == "chatgpt" {
            "loc=US
"
        } else {
            "<html>ok</html>"
        };
        m = m.route(svc.url, 200, body);
        if let Some(x) = svc.url2 {
            m = m.route(x, 401, "{}");
        }
    }
    let rows = streaming::run_table(std::sync::Arc::new(m), Family::V4, 5.0, "Orig?", |_| None);
    assert_eq!(rows.len(), 18);
    assert!(
        rows.iter().all(|r| matches!(
            r.status,
            streaming::Unlock::Unlocked | streaming::Unlock::Reachable
        )),
        "{rows:?}"
    );
    // reachable_only set is exactly AmazonPV/Line/DeepSeek/AppleTV+
    let ro: Vec<&str> = streaming::SERVICES
        .iter()
        .filter(|s| s.reachable_only)
        .map(|s| s.key)
        .collect();
    assert_eq!(ro, vec!["primevideo", "line", "deepseek", "appletv"]);
}

fn probe(status: u16, url: &str, body: &str) -> streaming::Probe {
    streaming::Probe {
        status: Some(status),
        final_url: url.into(),
        body: body.into(),
        complete: true,
        headers: vec![],
        redirect_rejected: false,
    }
}
fn svc_of(key: &str) -> &'static streaming::Service {
    streaming::SERVICES.iter().find(|s| s.key == key).unwrap()
}
#[test]
fn streaming_counterexamples_15() {
    use streaming::Unlock::*;
    let cls = |key: &str, p: &streaming::Probe| streaming::classify(svc_of(key), p, None, "Orig?");
    // 1 YouTube Premium phrase is not YouTube blocked
    assert_eq!(
        cls(
            "youtube",
            &probe(
                200,
                "https://www.youtube.com/premium",
                "<p>YouTube Premium is not available in your country</p>"
            )
        )
        .0,
        Unlocked
    );
    // 2 YouTube itself locked
    assert_eq!(
        cls(
            "youtube",
            &probe(
                200,
                "https://www.youtube.com/premium",
                "<p>YouTube is not available in your country</p>"
            )
        )
        .0,
        Blocked
    );
    // 3 ChatGPT forbidden loc
    assert_eq!(
        cls(
            "chatgpt",
            &probe(
                200,
                "https://chatgpt.com/cdn-cgi/trace",
                "loc=CN
"
            )
        ),
        (Blocked, "[CN]".into())
    );
    // 4 ChatGPT no loc -> unknown, no second probe
    assert_eq!(
        cls(
            "chatgpt",
            &probe(
                200,
                "https://chatgpt.com/cdn-cgi/trace",
                "ip=1.2.3.4
"
            )
        )
        .0,
        Unknown
    );
    // 5 ChatGPT api 403 without evidence -> unknown; with code -> blocked
    let trace = probe(
        200,
        "https://chatgpt.com/cdn-cgi/trace",
        "loc=US
",
    );
    let api = probe(
        403,
        "https://api.openai.com/v1/models",
        "{\"error\":{\"message\":\"nope\"}}",
    );
    assert_eq!(
        streaming::classify(svc_of("chatgpt"), &trace, Some(&api), "Orig?").0,
        Unknown
    );
    let api2 = probe(
        403,
        "https://api.openai.com/v1/models",
        "{\"error\":{\"code\":\"unsupported_country_region_territory\"}}",
    );
    assert_eq!(
        streaming::classify(svc_of("chatgpt"), &trace, Some(&api2), "Orig?").0,
        Blocked
    );
    let api3 = probe(
        403,
        "https://api.openai.com/v1/models",
        "{\"blocked\":false}",
    );
    assert_eq!(
        streaming::classify(svc_of("chatgpt"), &trace, Some(&api3), "Orig?").0,
        Unknown
    );
    // 6 Netflix region from scoped JSON beats URL; URL locale fallback
    assert_eq!(
        cls(
            "netflix",
            &probe(
                200,
                "https://www.netflix.com/en-gb/title/70143836",
                "{\"viewer\":{\"country\":\"JP\"}}"
            )
        ),
        (Unlocked, "[JP]".into())
    );
    assert_eq!(
        cls(
            "netflix",
            &probe(200, "https://www.netflix.com/pt-br/title/70143836", "ok")
        ),
        (Unlocked, "[BR]".into())
    );
    // 7 Netflix nsfw first + second ok -> Orig tag
    let nf1 = probe(200, "https://www.netflix.com/nsfw", "ok");
    let nf2 = probe(
        200,
        "https://www.netflix.com/title/80018499",
        "{\"country\":\"US\"}",
    );
    assert!(streaming::needs_second(svc_of("netflix"), &nf1));
    assert_eq!(
        streaming::classify(svc_of("netflix"), &nf1, Some(&nf2), "Orig?"),
        (Unlocked, "[US/Orig?]".into())
    );
    // 8 429/503/3xx residue -> unknown not blocked
    assert_eq!(
        cls("tiktok", &probe(429, "https://www.tiktok.com/", "slow")).0,
        Unknown
    );
    assert_eq!(
        cls("tiktok", &probe(503, "https://www.tiktok.com/", "down")).0,
        Unknown
    );
    assert_eq!(
        cls("github", &probe(302, "https://github.com/", "")).0,
        Unknown
    );
    // 9 challenge header / strong marker -> unknown
    let mut ch = probe(403, "https://www.tiktok.com/", "x");
    ch.headers = vec![("cf-mitigated".into(), "challenge".into())];
    assert_eq!(cls("tiktok", &ch).0, Unknown);
    assert_eq!(
        cls(
            "tiktok",
            &probe(
                200,
                "https://www.tiktok.com/",
                "<title>Just a moment...</title>"
            )
        )
        .0,
        Unknown
    );
    // 10 truncated 200 -> unknown (gate services)
    let mut tr = probe(200, "https://www.instagram.com/", "ok");
    tr.complete = false;
    assert_eq!(cls("instagram", &tr).0, Unknown);
    // 11 foreign final host bare 200 -> unknown
    assert_eq!(
        cls("instagram", &probe(200, "https://portal.example/", "ok")).0,
        Unknown
    );
    // 12 script-only lock phrase does not block PrimeVideo; visible does
    assert_eq!(
        cls(
            "primevideo",
            &probe(
                200,
                "https://www.primevideo.com/",
                "<script>\"Not available in your region\"</script>ok"
            )
        )
        .0,
        Reachable
    );
    assert_eq!(
        cls(
            "primevideo",
            &probe(
                200,
                "https://www.primevideo.com/",
                "<p>Not available in your region</p>"
            )
        )
        .0,
        Blocked
    );
    // 13 Disney unavailable path segment vs help route
    assert_eq!(
        cls(
            "disney",
            &probe(200, "https://www.disneyplus.com/en-gb/unavailable", "ok")
        )
        .0,
        Blocked
    );
    assert_eq!(
        cls(
            "disney",
            &probe(200, "https://www.disneyplus.com/help/unavailable", "ok")
        )
        .0,
        Unlocked
    );
    // 14 TikTok access denied only in title structure
    assert_eq!(
        cls(
            "tiktok",
            &probe(
                200,
                "https://www.tiktok.com/",
                "<title>Access Denied</title>"
            )
        )
        .0,
        Blocked
    );
    assert_eq!(
        cls(
            "tiktok",
            &probe(
                200,
                "https://www.tiktok.com/",
                "<p>Access Denied is a song</p>{\"region\":\"US\"}"
            )
        )
        .0,
        Unlocked
    );
    // 15 WhatsApp unlocked (not reachable), DeepSeek reachable
    assert_eq!(
        cls("whatsapp", &probe(200, "https://www.whatsapp.com/", "ok")).0,
        Unlocked
    );
    assert_eq!(
        cls("deepseek", &probe(200, "https://www.deepseek.com/", "ok")).0,
        Reachable
    );
    // 16 Gemini faq query param does not block; path does
    assert_eq!(
        cls(
            "gemini",
            &probe(200, "https://gemini.google.com/app?utm=faq", "ok")
        )
        .0,
        Unlocked
    );
    assert_eq!(
        cls("gemini", &probe(302, "https://gemini.google.com/faq", "")).0,
        Blocked
    );
}
#[test]
fn dns_wire_and_tables() {
    assert_eq!(dns::DNS_PLAIN.len(), 26);
    assert_eq!(
        dns::DNS_PLAIN
            .iter()
            .map(|(_, ips)| ips.len())
            .sum::<usize>(),
        50
    );
    assert_eq!(dns::DNS_DOH.len(), 15);
    assert_eq!(dns::DNS_DOT.len(), 12);
    assert_eq!(dns::DNS_V6.len(), 13);
    assert_eq!(dns::DNS_DOH6.len(), 7);
    let q = dns::build_query(0x1234, "google.com", dns::QTYPE_A).unwrap();
    // craft response: echo question + one A answer via compression pointer
    let mut resp = q.clone();
    resp[2] = 0x81;
    resp[3] = 0x80;
    resp[6] = 0;
    resp[7] = 1;
    resp.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 8, 8, 8, 8]);
    assert!(dns::dns_test_ok(&resp, 0x1234, &q));
    assert!(!dns::dns_test_ok(&q, 0x1234, &q)); // QR=0 echo rejected
    let parsed = dns::parse_response(&resp).unwrap();
    assert_eq!(parsed.answers[0].text.as_deref(), Some("8.8.8.8"));
    assert_eq!(
        dns::reverse_name("8.8.4.4".parse().unwrap()),
        "4.4.8.8.in-addr.arpa"
    );
}
#[test]
fn dns_ptr_and_dnsbl_mock() {
    // Sandbox blocks UDP send (EPERM even on loopback, verified), so PTR/DNSBL
    // run against an in-process mock Resolver; wire codec is tested above and
    // query_udp shares build/parse. Live UDP remains integration-stage.
    struct MockResolver;
    impl dns::Resolver for MockResolver {
        fn query(&self, domain: &str, qtype: u16) -> Option<Vec<String>> {
            match (domain, qtype) {
                ("8.8.8.8.in-addr.arpa", dns::QTYPE_PTR) => Some(vec!["dns.google".into()]),
                ("dns.google", dns::QTYPE_A) => Some(vec!["8.8.8.8".into()]),
                _ => Some(vec![]),
            }
        }
    }
    let ptr = dns::ptr_check(&MockResolver, "8.8.8.8".parse().unwrap());
    assert_eq!(ptr["ptr"], "dns.google", "{ptr}");
    assert_eq!(ptr["fcrdns"], true);
    assert_eq!(mail::DNSBL_LISTS.len(), 29);
    assert_eq!(
        mail::classify_dnsbl("zen.spamhaus.org", Some(&["127.0.0.10".into()])),
        mail::DnsblVerdict::Pbl
    );
    assert_eq!(
        mail::classify_dnsbl("bl.spamcop.net", Some(&["127.255.255.254".into()])),
        mail::DnsblVerdict::Unknown
    );
    assert_eq!(
        mail::classify_dnsbl("bl.spamcop.net", Some(&[])),
        mail::DnsblVerdict::Clean
    );
    assert_eq!(
        mail::dnsbl_qname("8.8.4.4".parse().unwrap(), "zen.spamhaus.org"),
        "4.4.8.8.zen.spamhaus.org"
    );
    // full DNSBL run: zen listed, rest clean
    struct BlResolver;
    impl dns::Resolver for BlResolver {
        fn query(&self, domain: &str, _t: u16) -> Option<Vec<String>> {
            if domain.ends_with("zen.spamhaus.org") {
                Some(vec!["127.0.0.2".into()])
            } else {
                Some(vec![])
            }
        }
    }
    let bl = mail::check_dnsbl(&BlResolver, "8.8.4.4".parse().unwrap());
    assert_eq!((bl.total, bl.marked, bl.clean), (29, 1, 28));
    let bl6 = mail::check_dnsbl(&BlResolver, "2606:4700:4700::1111".parse().unwrap());
    assert_eq!(bl6.total, 1); // v6 only zen
}
#[test]
fn mail_mx_mock() {
    struct MxResolver;
    impl dns::Resolver for MxResolver {
        fn query(&self, _d: &str, _t: u16) -> Option<Vec<String>> {
            Some(vec!["mx.example.invalid".into()])
        }
    }
    assert_eq!(
        mail::check_mx_with(
            &MxResolver,
            "gmail.com",
            Duration::from_secs(4),
            4,
            std::sync::Arc::new(|_, _| true)
        ),
        Some(true)
    );
    assert_eq!(
        mail::check_mx_with(
            &MxResolver,
            "gmail.com",
            Duration::from_secs(4),
            4,
            std::sync::Arc::new(|_, _| false)
        ),
        Some(false)
    );
}
#[test]
fn speed_tables_and_math() {
    assert_eq!(speed::SPEED_REGIONS.len(), 28);
    assert_eq!(speed::SPEED6_ENDPOINTS.len(), 11);
    assert_eq!(speed::proxy_hubs(4).len(), 5);
    assert_eq!(speed::proxy_hubs(6).len(), 5);
    assert_eq!(speed::mbps(12_500_000, 1.0), Some(100.0));
    assert_eq!(speed::mbps(100, 1.0), None); // below min sample
    let rows = speed::regional_run(4, |_, _, allot| (Some(10.0), allot.min(1_000_000), 1.0));
    assert_eq!(rows.len(), 28);
    assert!(speed::best_row(&rows).is_some());
    // Dynamic sharing: even if every node eats its full allotment,
    // all 28 regions get a download value within the 1GiB budget.
    let rows = speed::regional_run(4, |_, _, allot| (Some(10.0), allot, 1.0));
    assert!(rows
        .iter()
        .all(|r| r.down_mbps.is_some() && r.down_reason.is_none()));
    assert!(rows.iter().map(|r| r.bytes).sum::<u64>() <= speed::SPEED_RUN_CAP_BYTES);
}
fn mock_socks_server(expect_domain: &'static str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().take(2) {
            let mut s = stream.unwrap();
            let mut greet = [0u8; 4];
            let n = s.read(&mut greet).unwrap();
            let has_auth = n >= 4 && greet[3] == 0x02;
            if has_auth {
                s.write_all(&[0x05, 0x02]).unwrap();
                let mut hdr = [0u8; 2];
                s.read_exact(&mut hdr).unwrap();
                let mut u = vec![0u8; hdr[1] as usize];
                s.read_exact(&mut u).unwrap();
                let mut pl = [0u8; 1];
                s.read_exact(&mut pl).unwrap();
                let mut p = vec![0u8; pl[0] as usize];
                s.read_exact(&mut p).unwrap();
                assert_eq!(&u, b"user");
                assert_eq!(&p, b"pass");
                s.write_all(&[0x01, 0x00]).unwrap();
            } else {
                s.write_all(&[0x05, 0x00]).unwrap();
            }
            let mut head = [0u8; 5];
            s.read_exact(&mut head).unwrap();
            assert_eq!(head[3], 0x03, "socks5h ATYP must be domain");
            let dlen = head[4] as usize;
            let mut dom = vec![0u8; dlen];
            s.read_exact(&mut dom).unwrap();
            assert_eq!(String::from_utf8(dom).unwrap(), expect_domain);
            let mut prt = [0u8; 2];
            s.read_exact(&mut prt).unwrap();
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
                .unwrap();
            // answer probe HTTP if client sends it
            let mut buf = [0u8; 512];
            if let Ok(m) = s.read(&mut buf) {
                if m > 0 {
                    let _ = s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n");
                }
            }
        }
    });
    port
}
#[test]
fn socks5h_remote_resolution_and_probe() {
    // .invalid target can never resolve locally: success proves ATYP=3 wire form
    let req = socks::build_connect_request("phase2-target.invalid", 80).unwrap();
    assert_eq!(req[3], 0x03);
    let port = mock_socks_server("clients3.google.com");
    let r = socks::socks5_probe(
        "127.0.0.1",
        port,
        Some("user"),
        Some("pass"),
        Duration::from_secs(5),
    );
    assert!(r.ok, "{r:?}");
    assert!(!r.auth_unused);
    // one-sided auth rejected before any connection
    let e = socks::socks5_connect(
        "127.0.0.1",
        port,
        "example.com",
        80,
        Some("user"),
        None,
        Duration::from_secs(2),
        true,
    )
    .err()
    .unwrap();
    assert!(e.msg.contains("one-sided"));
    // audit3 E-11: overlong proxy hostname reports the baseline
    // idna error, not the whole host echoed back.
    let long = "a".repeat(300);
    let e = socks::socks5_connect(
        &long,
        1080,
        "example.com",
        80,
        None,
        None,
        Duration::from_secs(2),
        true,
    )
    .err()
    .unwrap();
    assert_eq!(e.msg, "label too long");
}
#[test]
fn batch_parse_label_rank() {
    let (nodes, invalid) = batch::parse_batch(
        "127.0.0.1:9,socks5://user:pass@127.0.0.1:1080,[::1]:443,socks5h://x:1,bad",
    );
    assert_eq!(nodes.len(), 3);
    assert_eq!(invalid.len(), 2);
    assert_eq!(batch::node_label(&nodes[1]), "socks5://***@127.0.0.1:1080");
    assert!(!format!("{:?}", batch::sanitized_node(&nodes[1])).contains("pass"));
    assert_eq!(batch::parse_host_port_strict("user@host:1080"), None);
    assert_eq!(
        batch::parse_host_port_strict("[::1]:1080"),
        Some(("::1".into(), 1080))
    );
    // audit3 P-13: bracket form must be an IP literal; Cf/fragment
    // hosts rejected (already host_bad, pinned here).
    assert_eq!(batch::parse_host_port_strict("[not-an-ip]:1080"), None);
    assert_eq!(batch::parse_host_port_strict("host#frag:1080"), None);
    assert_eq!(batch::parse_host_port_strict("host?x:1080"), None);
    assert_eq!(batch::parse_host_port_strict("ho\u{202e}st:1080"), None);
    assert_eq!(batch::parse_host_port_strict("ho\u{200d}st:1080"), None);
}
#[test]
fn tcp_ping_loopback() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in listener.incoming().take(3) {
            drop(s);
        }
    });
    let r = tcp_ping::tcp_ping_stats("127.0.0.1", port, 3, Duration::from_secs(2), 4);
    assert!(r.ok && r.ok_count == 3 && r.loss_pct == Some(0.0), "{r:?}");
    let s = tcp_ping::stats_from_samples(&[10.0, 20.0], 4, 4, 100.0, None);
    assert_eq!(s.avg_ms, Some(15.0));
    assert_eq!(s.loss_pct, Some(50.0));
}
#[test]
fn http_cache_and_retry() {
    let mut routes = HashMap::new();
    routes.insert(
        "https://ipwho.is/8.8.8.8".to_string(),
        Ok(transport::HttpResponse {
            status: 200,
            final_url: "https://ipwho.is/8.8.8.8".into(),
            headers: vec![],
            body: b"{}".to_vec().into(),
            complete: true,
            cache_gen: 0,
        }),
    );
    let m = MockTransport {
        routes,
        seen: Default::default(),
    };
    let c = std::sync::Arc::new(client(m));
    let mut req = transport::HttpRequest::get("https://ipwho.is/8.8.8.8");
    req.use_cache = true;
    c.get(&req).unwrap();
    c.get(&req).unwrap();
    assert_eq!(c.inner.seen_urls().len(), 1); // second from cache
}

#[test]
fn neon_regressions() {
    // socks probe framing: 1xx skipped, CL enforced
    assert_eq!(
        socks::probe_http_status(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"
        ),
        Some("204".into())
    );
    assert_eq!(
        socks::probe_http_status(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc"),
        None
    );
    assert_eq!(
        socks::probe_http_status(
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabc"
        ),
        None
    );
    // RDAP/net_contains prefix bound, no panic/false positive
    assert!(!providers::net_contains(
        ("8.8.8.0".parse().unwrap(), 33),
        "8.8.8.8".parse().unwrap()
    ));
    assert_eq!(providers::parse_cidr("8.8.8.0/33"), None);
    assert_eq!(providers::parse_cidr("2001:db8::/129"), None);
    // PBL vs listed mutually exclusive, listed wins
    assert_eq!(
        mail::classify_dnsbl(
            "zen.spamhaus.org",
            Some(&["127.0.0.10".into(), "127.0.0.2".into()])
        ),
        mail::DnsblVerdict::Listed
    );
    assert_eq!(
        mail::classify_dnsbl("zen.spamhaus.org", Some(&["127.0.0.11".into()])),
        mail::DnsblVerdict::Pbl
    );
    // Null MX
    struct NullMx;
    impl dns::Resolver for NullMx {
        fn query(&self, _d: &str, _t: u16) -> Option<Vec<String>> {
            Some(vec![".".into()])
        }
    }
    assert_eq!(
        mail::check_mx_with(
            &NullMx,
            "example.invalid",
            Duration::from_secs(1),
            4,
            std::sync::Arc::new(|_, _| panic!("must not connect"))
        ),
        Some(false)
    );
    // PTR all-names fail-closed
    struct PtrResolver;
    impl dns::Resolver for PtrResolver {
        fn query(&self, d: &str, t: u16) -> Option<Vec<String>> {
            if t == dns::QTYPE_PTR {
                Some(vec!["a.example.invalid".into(), "b.example.invalid".into()])
            } else if d.starts_with('a') {
                Some(vec!["8.8.8.8".into()])
            } else {
                None
            }
        }
    }
    let v = dns::ptr_check(&PtrResolver, "8.8.8.8".parse().unwrap());
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["fcrdns"], true, "{v}");
    assert_eq!(v["ptr"], "a.example.invalid", "{v}");
    // All PTR names definitively mismatch -> fcrdns=false;
    // all forward queries fail -> ok=false. PTR existence alone
    // must never confirm.
    struct PtrAllMismatch;
    impl dns::Resolver for PtrAllMismatch {
        fn query(&self, _d: &str, t: u16) -> Option<Vec<String>> {
            if t == dns::QTYPE_PTR {
                Some(vec!["a.example.invalid".into(), "b.example.invalid".into()])
            } else {
                Some(vec!["8.8.4.4".into()])
            }
        }
    }
    let v = dns::ptr_check_with_fallback(
        &PtrAllMismatch,
        None::<&PtrAllMismatch>,
        "8.8.8.8".parse().unwrap(),
    );
    assert_eq!(v["fcrdns"], false, "{v}");
    struct PtrAllFail;
    impl dns::Resolver for PtrAllFail {
        fn query(&self, _d: &str, t: u16) -> Option<Vec<String>> {
            if t == dns::QTYPE_PTR {
                Some(vec!["a.example.invalid".into()])
            } else {
                None
            }
        }
    }
    let v =
        dns::ptr_check_with_fallback(&PtrAllFail, None::<&PtrAllFail>, "8.8.8.8".parse().unwrap());
    assert_eq!(v["ok"], false, "{v}");
    // UTF-8 batch inputs do not panic
    let (nodes, errs) = batch::parse_batch("socks5://%aé:p@127.0.0.1:9,éééééx:80");
    assert!(errs.is_empty(), "{errs:?}");
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].host, "127.0.0.1");
    assert_eq!(nodes[0].user.as_deref(), Some("%aé"));
    assert_eq!(nodes[1].host, "éééééx");
}

#[test]
fn neon2_regressions() {
    use acheck_leg_network::{dns, egress, mail, socks, streaming};
    // H7 strict 200
    assert_eq!(
        socks::probe_http_status(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
        Some("200".into())
    );
    assert_eq!(
        socks::probe_http_status(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"),
        None
    );
    assert_eq!(
        socks::probe_http_status(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
        None
    );
    assert_eq!(
        socks::probe_http_status(b"HTTP/1.1 200 OK\r\nX-A: 1\r\n\r\n"),
        None
    );
    assert_eq!(
        socks::probe_http_status(b"HTTP/1.1 204 No Content\r\n\r\n"),
        Some("204".into())
    );
    assert_eq!(
        socks::probe_http_status(b"HTTP/1.1 200 OK\r\nBadLine\r\nContent-Length: 0\r\n\r\n"),
        None
    );
    let mut many = Vec::new();
    for _ in 0..9 {
        many.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
    }
    many.extend_from_slice(b"HTTP/1.1 204 No Content\r\n\r\n");
    assert_eq!(socks::probe_http_status(&many), None);
    // DNSBL dual record
    let f = mail::classify_dnsbl_flags(
        "zen.spamhaus.org",
        Some(&["127.0.0.2".into(), "127.0.0.10".into()]),
    );
    assert!(f.listed && f.pbl && !f.unknown);
    // egress strict public unicast (NAT64 private embedded, doc, 6to4)
    assert!(!egress::is_public_unicast(
        "64:ff9b::a00:1".parse().unwrap()
    ));
    assert!(egress::is_public_unicast(
        "64:ff9b::808:808".parse().unwrap()
    ));
    assert!(!egress::is_public_unicast(
        "2002:0808:0808::1".parse().unwrap()
    ));
    assert!(!egress::is_public_unicast("3fff::1".parse().unwrap()));
    // DNS decode: compression loop / bomb rejected, CNAME text parsed
    assert_eq!(dns::decode_name(&[0xC0, 0x00], 0), None);
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&7u16.to_be_bytes());
    pkt.extend_from_slice(&0x8180u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&[0; 4]);
    pkt.extend_from_slice(&dns::encode_name("a.example.invalid").unwrap());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&[0xC0, 0x0C]);
    pkt.extend_from_slice(&5u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&60u32.to_be_bytes());
    let target = dns::encode_name("b.example.invalid").unwrap();
    pkt.extend_from_slice(&(target.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&target);
    let r = dns::parse_response(&pkt).unwrap();
    assert_eq!(r.answers[0].text.as_deref(), Some("b.example.invalid"));
    // dot_exchange rejects wrong ID / non-echoed question
    let q = dns::build_query(42, "google.com", dns::QTYPE_A).unwrap();
    let mut resp = q.clone();
    resp[2] = 0x81;
    resp[3] = 0x80;
    resp[6] = 0;
    resp[7] = 1;
    resp.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 8, 8, 8, 8]);
    let frame = |b: &[u8]| {
        let mut v = (b.len() as u16).to_be_bytes().to_vec();
        v.extend_from_slice(b);
        v
    };
    // Replayed response with id 0: dot_exchange generates ids in
    // 1..=65534, so this can never validate. Deterministic
    // rejection, no if-let dual pass.
    resp[0] = 0;
    resp[1] = 0;
    let mut cur = std::io::Cursor::new(frame(&resp));
    let out = dns::dot_exchange(&mut cur, "google.com", dns::QTYPE_A);
    assert!(out.is_none(), "id-mismatched replay must be rejected");
    // streaming UTF-8 unescape must not panic; Reddit word boundary
    let svc = streaming::SERVICES
        .iter()
        .find(|s| s.key == "reddit")
        .unwrap();
    let probe = |body: &str| streaming::Probe {
        status: Some(200),
        final_url: "https://www.reddit.com/".into(),
        body: body.into(),
        complete: true,
        headers: vec![],
        redirect_rejected: false,
    };
    assert_eq!(
        streaming::classify(
            svc,
            &probe("<title>Unblocked &amp; free éééééé</title>"),
            None,
            "Orig?"
        )
        .0,
        streaming::Unlock::Unlocked
    );
    assert_eq!(
        streaming::classify(svc, &probe("<title>Not blocked</title>"), None, "Orig?").0,
        streaming::Unlock::Unlocked
    );
    assert_eq!(
        streaming::classify(
            svc,
            &probe("<title>Not blocked. Blocked in your country</title>"),
            None,
            "Orig?"
        )
        .0,
        streaming::Unlock::Blocked
    );
    assert_eq!(
        streaming::visible_text("&éééééééééééé; &amp; ok"),
        "&éééééééééééé; & ok"
    );
}

#[test]
fn neon3_mx_first_success_not_blocked() {
    struct TwoMx;
    impl dns::Resolver for TwoMx {
        fn query(&self, _d: &str, _t: u16) -> Option<Vec<String>> {
            Some(vec![
                "slow.example.invalid".into(),
                "fast.example.invalid".into(),
            ])
        }
    }
    let t0 = std::time::Instant::now();
    let v = mail::check_mx_with(
        &TwoMx,
        "example.invalid",
        Duration::from_secs(4),
        4,
        std::sync::Arc::new(|host: &str, _| {
            if host.starts_with("slow") {
                std::thread::sleep(Duration::from_secs(3));
                false
            } else {
                true
            }
        }),
    );
    assert_eq!(v, Some(true));
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "hung MX blocked verdict: {:?}",
        t0.elapsed()
    );
}
#[test]
fn neon3_idna_punycode() {
    assert_eq!(
        dns::idna_encode("bücher.example").unwrap(),
        "xn--bcher-kva.example"
    );
    assert_eq!(dns::idna_encode("münchen.de").unwrap(), "xn--mnchen-3ya.de");
    assert_eq!(
        dns::idna_encode("例え.テスト").unwrap(),
        "xn--r8jz45g.xn--zckzah"
    );
    assert_eq!(dns::idna_encode("example.com.").unwrap(), "example.com.");
    let req = acheck_leg_network::socks::build_connect_request("bücher.example", 443).unwrap();
    assert!(String::from_utf8_lossy(&req).contains("xn--bcher-kva.example"));
}
#[test]
fn neon2_dot_validate_response_strict() {
    let q = dns::build_query(0x1234, "example.com", 1).unwrap();
    let mut resp = q.clone();
    resp[2] = 0x81;
    resp[3] = 0x80; // QR+RD+RA, rcode 0
    resp[6] = 0;
    resp[7] = 0;
    assert!(dns::validate_response(&resp, 0x1234, &q).is_some());
    // wrong ID
    assert!(dns::validate_response(&resp, 0x9999, &q).is_none());
    // QR=0
    let mut r2 = resp.clone();
    r2[2] = 0x01;
    assert!(dns::validate_response(&r2, 0x1234, &q).is_none());
    // TC set
    let mut r3 = resp.clone();
    r3[2] = 0x83;
    assert!(dns::validate_response(&r3, 0x1234, &q).is_none());
    // opcode != 0
    let mut r4 = resp.clone();
    r4[2] = 0x89;
    assert!(dns::validate_response(&r4, 0x1234, &q).is_none());
    // question not echoed
    let q2 = dns::build_query(0x1234, "other.example", 1).unwrap();
    assert!(dns::validate_response(&resp, 0x1234, &q2).is_none());
    // qtype mismatch
    let q3 = dns::build_query(0x1234, "example.com", 28).unwrap();
    assert!(dns::validate_response(&resp, 0x1234, &q3).is_none());
    // truncated packet
    assert!(dns::validate_response(&resp[..8], 0x1234, &q).is_none());
}

#[test]
fn neon4_punycode_overflow_qdcount_zero_timeout() {
    // Long high-codepoint label: rejected, no overflow panic/wrap.
    let long = "😀".repeat(100);
    assert!(dns::idna_encode(&format!("{long}.example")).is_err());
    let long2 = "\u{10ffff}".repeat(59);
    assert!(dns::idna_encode(&format!("{long2}.example")).is_err());
    assert_eq!(
        transport::nonzero_timeout(Duration::ZERO),
        Duration::from_millis(1)
    );
    assert_eq!(
        transport::nonzero_timeout(Duration::from_secs(2)),
        Duration::from_secs(2)
    );
    // qdcount != 1 rejected even with echoed question bytes.
    let q = dns::build_query(7, "google.com", dns::QTYPE_A).unwrap();
    let mut resp = q.clone();
    resp[2] = 0x81;
    resp[3] = 0x80;
    assert!(dns::validate_response(&resp, 7, &q).is_some());
    resp[5] = 0; // qdcount 0
    assert!(dns::validate_response(&resp, 7, &q).is_none());
    resp[5] = 2; // qdcount 2
    assert!(dns::validate_response(&resp, 7, &q).is_none());
}

#[test]
fn neon4_charset_and_singleflight() {
    use transport::decode_body;
    assert_eq!(
        decode_body(&[0x80], "text/html; charset=iso-8859-1"),
        "\u{80}"
    );
    assert_eq!(
        decode_body(&[0x80], "text/html; charset=windows-1252"),
        "\u{20ac}"
    );
    assert_eq!(
        decode_body(&[0xFF], "text/html; charset=unknown-fixture"),
        "\u{fffd}"
    );
    assert_eq!(decode_body("AB".as_bytes(), "text/html"), "AB");
    // x-charset must not match (parameter boundary)
    assert_eq!(
        decode_body(&[0x80], "text/html; x-charset=windows-1252"),
        "\u{fffd}"
    );
    let utf32: Vec<u8> = "AB"
        .chars()
        .flat_map(|c| (c as u32).to_le_bytes())
        .collect();
    assert_eq!(decode_body(&utf32, "text/html; charset=utf-32"), "AB");
    // GBK lock phrase survives
    let gbk = [0xB2, 0xBB, 0xBF, 0xC9, 0xD3, 0xC3]; // 不可用 GBK
    assert_eq!(decode_body(&gbk, "text/html; charset=gbk"), "不可用");

    // Singleflight: 8 concurrent same-key cached gets = 1 fetch.
    struct SlowMock {
        calls: std::sync::atomic::AtomicUsize,
    }
    impl transport::Transport for SlowMock {
        fn get(&self, _req: &transport::HttpRequest) -> Result<transport::HttpResponse, String> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(250));
            Ok(transport::HttpResponse {
                status: 200,
                final_url: "https://example.invalid/".into(),
                headers: vec![],
                body: b"ok".to_vec().into(),
                complete: true,
                cache_gen: 0,
            })
        }
    }
    let mut hc = HttpClient::new(SlowMock {
        calls: std::sync::atomic::AtomicUsize::new(0),
    });
    hc.retry_sleep = Duration::ZERO;
    let client = std::sync::Arc::new(hc);
    let req = transport::HttpRequest::get("https://example.invalid/");
    // Barrier start: all 8 enter get() together, so without
    // singleflight each would fetch (250ms leader window).
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let c = client.clone();
            let r = req.clone();
            let b = barrier.clone();
            std::thread::spawn(move || {
                b.wait();
                c.get(&r).map(|x| x.body)
            })
        })
        .collect();
    for h in handles {
        assert_eq!(&*h.join().unwrap().unwrap(), b"ok");
    }
    assert_eq!(
        client.inner.calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "singleflight must collapse concurrent same-key fetches"
    );
}

#[test]
fn neon3b_null_mx_wire_and_empty_target() {
    // Wire Null MX (RFC 7505): preference 0, target root "." (one zero byte).
    let q = dns::build_query(0x2222, "example.invalid", dns::QTYPE_MX).unwrap();
    let mut resp = q.clone();
    resp[2] = 0x81;
    resp[3] = 0x80;
    resp[6] = 0;
    resp[7] = 1; // ancount=1
    resp.extend_from_slice(&[0xc0, 0x0c]); // name pointer
    resp.extend_from_slice(&dns::QTYPE_MX.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&60u32.to_be_bytes());
    resp.extend_from_slice(&3u16.to_be_bytes()); // rdlen: pref + root
    resp.extend_from_slice(&[0, 0, 0]);
    let parsed = dns::parse_response(&resp).expect("parse null MX");
    assert_eq!(
        parsed.answers[0].text.as_deref(),
        Some("."),
        "root target must decode as ."
    );
    // Resolver returning the decoded empty/root forms must not connect.
    for target in [".", "", "0 ."] {
        struct R(&'static str);
        impl dns::Resolver for R {
            fn query(&self, _d: &str, _t: u16) -> Option<Vec<String>> {
                Some(vec![self.0.into()])
            }
        }
        assert_eq!(
            mail::check_mx_with(
                &R(target),
                "example.invalid",
                Duration::from_secs(1),
                4,
                std::sync::Arc::new(|_, _| panic!("null MX must not connect"))
            ),
            Some(false),
            "target {target:?}"
        );
    }
}

#[test]
fn neon3b_streaming_total_deadline() {
    struct Slow;
    impl transport::Transport for Slow {
        fn get(&self, _req: &transport::HttpRequest) -> Result<transport::HttpResponse, String> {
            std::thread::sleep(Duration::from_secs(3)); // ignores req.timeout
            Err("slow".into())
        }
    }
    let t0 = std::time::Instant::now();
    let rows = streaming::run_table(std::sync::Arc::new(Slow), Family::V4, 0.3, "Orig?", |_| {
        None
    });
    assert_eq!(rows.len(), 18);
    assert!(
        rows.iter().all(|r| r.status == streaming::Unlock::Failed),
        "{rows:?}"
    );
    assert!(
        t0.elapsed() < Duration::from_millis(1500),
        "no total deadline: {:?}",
        t0.elapsed()
    );
}

#[test]
fn neon3c_utf8_panic_and_chunked_truncation() {
    // 8-byte multibyte version token: byte-index slicing panicked.
    assert_eq!(
        socks::probe_http_status("éééé 204 No\r\nContent-Length: 0\r\n\r\n".as_bytes()),
        None
    );
    assert_eq!(
        socks::probe_http_status("HTTP/é.1 204 No\r\n\r\n".as_bytes()),
        None
    );
}

#[test]
fn pool_bounded_order_deadline_panic() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    // order preserved
    let out = pool::map_deadline((0..20).collect::<Vec<_>>(), None, |i| i * 2);
    assert_eq!(out, (0..20).map(|i| Some(i * 2)).collect::<Vec<_>>());
    // deadline discards slow jobs
    let t0 = std::time::Instant::now();
    let out = pool::map_deadline(vec![1, 2], Some(t0 + Duration::from_millis(100)), |i| {
        std::thread::sleep(Duration::from_millis(600));
        i
    });
    assert_eq!(out, vec![None, None]);
    assert!(
        t0.elapsed() < Duration::from_millis(500),
        "{:?}",
        t0.elapsed()
    );
    // scoped: concurrency capped
    let cur = AtomicUsize::new(0);
    let peak = AtomicUsize::new(0);
    let out = pool::map_scoped((0..29).collect::<Vec<_>>(), 16, |i| {
        let n = cur.fetch_add(1, Ordering::SeqCst) + 1;
        peak.fetch_max(n, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(30));
        cur.fetch_sub(1, Ordering::SeqCst);
        i
    });
    assert!(out.iter().all(|o| o.is_some()));
    assert!(
        peak.load(Ordering::SeqCst) <= 16,
        "peak {}",
        peak.load(Ordering::SeqCst)
    );
    assert!(peak.load(Ordering::SeqCst) >= 2);
    // panic -> None, pool survives
    let out = pool::map_deadline(
        vec![1, 2],
        None,
        |i| {
            if i == 1 {
                panic!("boom")
            } else {
                i
            }
        },
    );
    assert_eq!(out, vec![None, Some(2)]);
}

#[test]
fn neon5_empty_creds_auth_unused_and_label() {
    // socks5://:@host: empty credentials are no credentials
    // (Python auth_unused = bool(ok and username and password ...)).
    let nd = batch::parse_node_line("socks5://:@127.0.0.1:1080").unwrap();
    assert_eq!(batch::node_label(&nd), "socks5://127.0.0.1:1080");
    let port = mock_socks_server("clients3.google.com");
    let r = socks::socks5_probe(
        "127.0.0.1",
        port,
        Some(""),
        Some(""),
        Duration::from_secs(5),
    );
    assert!(r.ok, "{r:?}");
    assert!(!r.auth_unused, "empty creds must not count as unused auth");
}

#[test]
fn self_audit_net_red() {
    // speed: NaN secs must not yield Some(NaN) (best_row partial_cmp unwrap)
    assert_eq!(speed::mbps(1_000_000, f64::NAN), None);
    assert_eq!(speed::mbps(1_000_000, f64::INFINITY), None);
    let nan_row = speed::SpeedRow {
        region: "x".into(),
        host: "h".into(),
        url: "u".into(),
        latency_ms: None,
        down_mbps: Some(f64::NAN),
        bytes: 1,
        down_reason: None,
    };
    assert!(speed::best_row(&[nan_row]).is_none());
    // regional_run: measure returning >allot / huge bytes must clamp, not overflow spent
    let rows = speed::regional_run(4, |_, _, _| (Some(1.0), u64::MAX, 1.0));
    assert!(rows.iter().all(|r| r.bytes <= speed::DL_CAP_BYTES));
    assert!(rows.iter().map(|r| r.bytes).sum::<u64>() <= speed::SPEED_RUN_CAP_BYTES);
    // tcp stats: count < ok samples must not underflow; NaN sample must not poison
    let s = tcp_ping::stats_from_samples(&[10.0, 20.0], 1, 1, 100.0, None);
    assert_eq!(s.loss_pct, Some(0.0));
    let s = tcp_ping::stats_from_samples(&[f64::NAN, 20.0], 2, 2, 100.0, None);
    assert!(s.avg_ms.map(|v| v.is_finite()).unwrap_or(true), "{s:?}");
    // streaming timeout inf must not panic in Duration::from_secs_f64
    let t = std::sync::Arc::new(MockTransport::new().route("https://example.com/", 200, "ok"));
    let p = streaming::probe_url(&t, "https://example.com/", Family::Any, f64::INFINITY);
    assert_eq!(p.status, Some(200));
    // dns encode_name: control/space in ASCII label must be rejected
    assert!(dns::encode_name("bad host.example").is_err());
    assert!(dns::encode_name("bad\nhost.example").is_err());
    assert!(dns::idna_encode("exa mple.com").is_err());
    // batch: one-sided socks auth and ?/# in host rejected; invalid-utf8 pct creds rejected
    assert!(batch::parse_node_line("socks5://user@127.0.0.1:1080").is_none());
    assert!(batch::parse_node_line("socks5://:pass@127.0.0.1:1080").is_none());
    assert!(batch::parse_node_line("example.com?x:1080").is_none());
    assert!(batch::parse_node_line("socks5://%ff:%ff@127.0.0.1:1080").is_none());
    // mail MX: zero timeout is unknown, never a definitive false
    struct Mx;
    impl dns::Resolver for Mx {
        fn query(&self, _d: &str, _t: u16) -> Option<Vec<String>> {
            Some(vec!["mx.example.com".into()])
        }
    }
    let v = mail::check_mx_with(
        &Mx,
        "example.com",
        Duration::ZERO,
        4,
        std::sync::Arc::new(|_, _| false),
    );
    assert_eq!(v, None);
}

#[test]
fn self_audit_dns_rdata_name_overflow() {
    // PTR answer rdlen=2 but name labels extend past rdata into following bytes:
    // must be rejected, not parsed from beyond the record.
    let q = dns::build_query(7, "1.0.0.127.in-addr.arpa", dns::QTYPE_PTR).unwrap();
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&7u16.to_be_bytes());
    pkt.extend_from_slice(&0x8180u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // qd
    pkt.extend_from_slice(&1u16.to_be_bytes()); // an
    pkt.extend_from_slice(&[0; 4]);
    pkt.extend_from_slice(&q[12..]);
    pkt.extend_from_slice(&[0xC0, 0x0C]); // name ptr to question
    pkt.extend_from_slice(&dns::QTYPE_PTR.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&60u32.to_be_bytes());
    pkt.extend_from_slice(&2u16.to_be_bytes()); // rdlen=2
    pkt.extend_from_slice(&[3, b'a', b'b', b'c', 0]); // name needs 5 bytes
    assert!(
        dns::validate_response(&pkt, 7, &q).is_none()
            || dns::validate_response(&pkt, 7, &q).unwrap().answers[0]
                .text
                .is_none()
    );
}

#[test]
fn self_audit_shared_budget_reservation() {
    // Default download_count_shared must reserve before reading: two
    // concurrent streams sharing budget=100 must not each take 100.
    use std::sync::atomic::{AtomicU64, Ordering};
    use transport::Transport as _;
    struct Slow {
        read_cap: std::sync::Arc<AtomicU64>,
        calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }
    impl transport::Transport for Slow {
        fn get(&self, req: &transport::HttpRequest) -> Result<transport::HttpResponse, String> {
            // Record what was actually read, not just returned:
            // reserve-after-read would read 100+100 here.
            self.read_cap
                .fetch_add(req.cap_bytes as u64, Ordering::SeqCst);
            self.calls.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(50));
            Ok(transport::HttpResponse {
                status: 200,
                final_url: req.url.clone(),
                headers: vec![],
                body: vec![b'x'; req.cap_bytes].into(),
                complete: true,
                cache_gen: 0,
            })
        }
    }
    let budget = std::sync::Arc::new(AtomicU64::new(100));
    let read_cap = std::sync::Arc::new(AtomicU64::new(0));
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let t = std::sync::Arc::new(Slow {
        read_cap: read_cap.clone(),
        calls: calls.clone(),
    });
    let hs: Vec<_> = (0..2)
        .map(|_| {
            let (t, b) = (t.clone(), budget.clone());
            std::thread::spawn(move || {
                let mut r = transport::HttpRequest::get("https://example.com/");
                r.cap_bytes = 100;
                t.download_count_shared(&r, &b).0
            })
        })
        .collect();
    let total: u64 = hs.into_iter().map(|h| h.join().unwrap()).sum();
    assert!(total <= 100, "shared budget overshoot: {total}");
    assert_eq!(budget.load(Ordering::SeqCst), 100 - total);
    assert!(
        read_cap.load(Ordering::SeqCst) <= 100,
        "actually read {} > budget",
        read_cap.load(Ordering::SeqCst)
    );
}

#[test]
fn self_audit_cache_evict_exact_url() {
    // evict(".../a") must not evict cached ".../a|b" (prefix collision)
    let m = MockTransport::new()
        .route("https://example.com/a", 200, "A")
        .route("https://example.com/a|b", 200, "AB");
    let c = HttpClient::new(m);
    let _ = c
        .get(&transport::HttpRequest::get("https://example.com/a"))
        .unwrap();
    let _ = c
        .get(&transport::HttpRequest::get("https://example.com/a|b"))
        .unwrap();
    assert_eq!(c.cache_len(), 2);
    c.evict("https://example.com/a");
    assert_eq!(c.cache_len(), 1, "evict must match exact URL only");
}

// ---- self-audit2 fix-c regressions ----
#[test]
fn self_audit2_streaming_foreign_final_host_unknown() {
    // H1: 200 from a captive portal must not verdict Unlocked.
    for key in ["tiktok", "disney", "netflix", "youtube", "gemini", "claude"] {
        let svc = streaming::SERVICES.iter().find(|s| s.key == key).unwrap();
        let p = streaming::Probe {
            status: Some(200),
            final_url: "https://captive-portal.example.net/login".into(),
            body: "<html><title>Welcome</title>hello</html>".into(),
            complete: true,
            headers: vec![],
            redirect_rejected: false,
        };
        let (st, _) = streaming::classify(svc, &p, None, "Orig?");
        assert_eq!(st, streaming::Unlock::Unknown, "{key} foreign host");
    }
    // Same body on the real host still unlocks (tiktok).
    let svc = streaming::SERVICES
        .iter()
        .find(|s| s.key == "tiktok")
        .unwrap();
    let p = streaming::Probe {
        status: Some(200),
        final_url: "https://www.tiktok.com/".into(),
        body: "<html><title>TikTok</title></html>".into(),
        complete: true,
        headers: vec![],
        redirect_rejected: false,
    };
    assert_eq!(
        streaming::classify(svc, &p, None, "Orig?").0,
        streaming::Unlock::Unlocked
    );
}

#[test]
fn self_audit2_redirect_residue_not_success_not_cached() {
    // H2: 302 body is not the resource.
    let m = MockTransport::new().route(
        "https://api4.ipify.org?format=json",
        302,
        r#"{"ip":"8.8.8.8"}"#,
    );
    let c = std::sync::Arc::new(client(m));
    let mut req = transport::HttpRequest::get("https://api4.ipify.org?format=json");
    req.attempts = 1;
    assert!(c.get(&req).is_err(), "302 must not be Ok");
    assert_eq!(c.cache_len(), 0, "302 must not be cached");
    assert_eq!(
        egress::get_egress_ip(&c, Some(Duration::from_secs(2))),
        None
    );
}

#[test]
fn self_audit2_dns_malformed_and_foreign_owner() {
    // Build a response: question example.com A, answer owner
    // example.com, A rdlen=5 (malformed) -> resolver unknown path
    // is covered by validate+malformed flag here.
    let query = dns::build_query(0x1234, "example.com", dns::QTYPE_A).unwrap();
    let mut resp = Vec::new();
    resp.extend_from_slice(&0x1234u16.to_be_bytes());
    resp.extend_from_slice(&0x8180u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // qd
    resp.extend_from_slice(&1u16.to_be_bytes()); // an
    resp.extend_from_slice(&[0; 4]);
    resp.extend_from_slice(&query[12..]); // question echo
    resp.extend_from_slice(&[0xC0, 0x0C]); // owner = question name
    resp.extend_from_slice(&1u16.to_be_bytes()); // A
    resp.extend_from_slice(&1u16.to_be_bytes()); // IN
    resp.extend_from_slice(&60u32.to_be_bytes());
    resp.extend_from_slice(&5u16.to_be_bytes()); // rdlen 5 (malformed)
    resp.extend_from_slice(&[127, 0, 0, 2, 0]);
    let r = dns::validate_response(&resp, 0x1234, &query).expect("valid framing");
    assert!(r.answers[0].malformed, "rdlen!=4 A must be malformed");
    assert!(r.answers[0].text.is_none());
    // Foreign owner: answer owned by evil.example.
    let mut resp2 = Vec::new();
    resp2.extend_from_slice(&0x1234u16.to_be_bytes());
    resp2.extend_from_slice(&0x8180u16.to_be_bytes());
    resp2.extend_from_slice(&1u16.to_be_bytes());
    resp2.extend_from_slice(&1u16.to_be_bytes());
    resp2.extend_from_slice(&[0; 4]);
    resp2.extend_from_slice(&query[12..]);
    resp2.extend_from_slice(&dns::encode_name("evil.example").unwrap());
    resp2.extend_from_slice(&1u16.to_be_bytes());
    resp2.extend_from_slice(&1u16.to_be_bytes());
    resp2.extend_from_slice(&60u32.to_be_bytes());
    resp2.extend_from_slice(&4u16.to_be_bytes());
    resp2.extend_from_slice(&[127, 0, 0, 2]);
    assert!(
        dns::validate_response(&resp2, 0x1234, &query).is_none(),
        "foreign owner must be rejected"
    );
    // Wrong class.
    let mut resp3 = resp.clone();
    let class_off = resp3.len() - 5 - 2 - 4 - 2;
    resp3[class_off] = 0;
    resp3[class_off + 1] = 3; // CH class
    assert!(
        dns::validate_response(&resp3, 0x1234, &query).is_none(),
        "wrong class must be rejected"
    );
}

#[test]
fn self_audit2_threat_list_validity_gate() {
    // M8: one IP + captive-portal HTML is not a list.
    let mut html = String::from("<html><head><title>Sign in</title></head><body>\n");
    for i in 0..50 {
        html.push_str(&format!("<p>Please log in to continue {i}</p>\n"));
    }
    html.push_str("8.8.8.8\n</body></html>\n");
    assert_eq!(
        providers::parse_threat_list("tor_exit", &html),
        None,
        "HTML page must not parse as a threat list"
    );
    // Real list shape still parses (comments excluded).
    let mut real = String::from("; Spamhaus DROP\n# comment\n");
    for i in 0..60 {
        real.push_str(&format!("8.8.{i}.0/24 ; SBL{i}\n"));
    }
    assert_eq!(
        providers::parse_threat_list("spamhaus", &real).map(|v| v.len()),
        Some(60)
    );
    // audit3 P-11: truncated 1-entry lists fail closed per key.
    assert_eq!(
        providers::parse_threat_list("spamhaus", "8.8.0.0/16 ; SBL1\n"),
        None
    );
    assert_eq!(providers::parse_threat_list("tor_exit", "1.2.3.6\n"), None);
    // F-13 supersedes audit3 P-11 for feodo: its recommended list
    // is routinely single-digit, so a valid 1-entry list parses.
    assert_eq!(
        providers::parse_threat_list("feodo", "[{\"ip_address\":\"1.2.3.4\"}]").map(|v| v.len()),
        Some(1)
    );
}

#[test]
fn self_audit2_singleflight_waiter_timeout() {
    // M3: waiter honours its own budget, not the leader's sleep.
    struct Slow;
    impl transport::Transport for Slow {
        fn get(&self, req: &transport::HttpRequest) -> Result<transport::HttpResponse, String> {
            std::thread::sleep(Duration::from_millis(800));
            Ok(transport::HttpResponse {
                status: 200,
                final_url: req.url.clone(),
                headers: vec![],
                body: b"ok".to_vec().into(),
                complete: true,
                cache_gen: 0,
            })
        }
    }
    let c = std::sync::Arc::new(HttpClient::new(Slow));
    let c1 = c.clone();
    let leader = std::thread::spawn(move || {
        let mut r = transport::HttpRequest::get("https://example.com/");
        r.attempts = 1;
        r.timeout = Duration::from_secs(5);
        c1.get(&r)
    });
    std::thread::sleep(Duration::from_millis(50));
    let t0 = std::time::Instant::now();
    let mut r = transport::HttpRequest::get("https://example.com/");
    r.attempts = 1;
    r.timeout = Duration::from_millis(100);
    let waiter = c.get(&r);
    assert!(waiter.is_err(), "waiter must time out, got {waiter:?}");
    assert!(
        t0.elapsed() < Duration::from_millis(400),
        "waiter blocked {:?}",
        t0.elapsed()
    );
    assert!(leader.join().unwrap().is_ok());
    // Entry pruned: next call is a cache hit, instant.
    let t0 = std::time::Instant::now();
    assert!(c.get(&r).is_ok());
    assert!(t0.elapsed() < Duration::from_millis(100));
}

#[test]
fn self_audit2_mx_fanout_and_budget() {
    // M5/M6: 200 MX hosts, concurrency capped, total budget bound.
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct ManyMx;
    impl dns::Resolver for ManyMx {
        fn query(&self, _d: &str, _t: u16) -> Option<Vec<String>> {
            Some((0..200).map(|i| format!("mx{i}.example.com")).collect())
        }
    }
    let cur = std::sync::Arc::new(AtomicUsize::new(0));
    let peak = std::sync::Arc::new(AtomicUsize::new(0));
    let attempts = std::sync::Arc::new(AtomicUsize::new(0));
    let (cur2, peak2, att2) = (cur.clone(), peak.clone(), attempts.clone());
    let connect: mail::MxConnect = std::sync::Arc::new(move |_h, _to| {
        att2.fetch_add(1, Ordering::SeqCst);
        let n = cur2.fetch_add(1, Ordering::SeqCst) + 1;
        peak2.fetch_max(n, Ordering::SeqCst);
        // 400ms per attempt ignoring `to`: without the total
        // budget (3x100ms) 16 hosts at 8-wide take ~800ms.
        std::thread::sleep(Duration::from_millis(400));
        cur2.fetch_sub(1, Ordering::SeqCst);
        false
    });
    let t0 = std::time::Instant::now();
    let v = mail::check_mx_with(
        &ManyMx,
        "example.com",
        Duration::from_millis(100),
        4,
        connect,
    );
    // 200 MX truncated to 16 attempted: discarded hosts might
    // accept, so verdict is unknown, not definitive false.
    assert_eq!(v, None);
    assert!(
        peak.load(Ordering::SeqCst) <= 8,
        "peak {}",
        peak.load(Ordering::SeqCst)
    );
    assert!(
        t0.elapsed() < Duration::from_millis(600),
        "total budget not enforced: {:?}",
        t0.elapsed()
    );
    assert!(attempts.load(Ordering::SeqCst) <= 16);
}

#[test]
fn self_audit2_download_count_ok_semantics() {
    // M4 (leg default): budget 0 / empty / incomplete are not ok.
    use transport::Transport as _;
    let m = MockTransport::new().route("https://example.com/", 200, "hello");
    let req = transport::HttpRequest::get("https://example.com/");
    assert_eq!(m.download_count(&req), (5, true));
    let budget = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    assert_eq!(m.download_count_shared(&req, &budget), (0, false));
    let mut req0 = req.clone();
    req0.cap_bytes = 0;
    assert_eq!(m.download_count(&req0), (0, false));
}

#[test]
fn audit3_streaming_sample_cap_covers_past_python_cap() {
    // Python _STREAM_CAP is 512KiB: a lock phrase at 600KiB is
    // outside its sample and it verdicts Unlocked (measured
    // 2026-12-13, complete=True, phrase absent). Rust samples
    // 2MiB, so the same page is Blocked. The residual is only
    // past 2MiB, where both verdict on absence (baseline
    // sample semantics, deliberately kept: cap-hit is a complete
    // sample, not Unknown).
    use streaming::Unlock::*;
    let mut body = "x".repeat(600_000);
    body.push_str("<p>YouTube is not available in your country</p>");
    let p = probe(200, "https://www.youtube.com/premium", &body);
    assert_eq!(
        streaming::classify(svc_of("youtube"), &p, None, "Orig?").0,
        Blocked
    );
    // probe_url must request the 2MiB sample cap.
    let mock = std::sync::Arc::new(transport::MockTransport::new().route(
        "https://www.youtube.com/premium",
        200,
        "ok",
    ));
    let _ = streaming::probe_url(
        &mock,
        "https://www.youtube.com/premium",
        transport::Family::V4,
        5.0,
    );
    let seen = mock.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].cap_bytes, 2 * 1024 * 1024);
    assert!(seen[0].sample_cap);
}

#[test]
fn neon10_portal_blocked_is_unknown() {
    use streaming::Unlock::*;
    // F-07: portal page with lock phrases on a foreign host.
    for (key, body) in [
        ("youtube", "<p>YouTube is not available in your country</p>"),
        ("primevideo", "<p>not available in your region</p>"),
        ("reddit", "<title>Blocked</title>"),
        ("disney", "<h1>not available in your region</h1>"),
    ] {
        let p = probe(200, "https://captive-portal.example.net/login", body);
        assert_eq!(
            streaming::classify(svc_of(key), &p, None, "Orig?").0,
            Unknown,
            "{key} portal must be unknown, not blocked"
        );
    }
}

#[test]
fn neon10_f01_http404_clean_ip_mock() {
    // F-01 full-stack: MockTransport 404 -> HttpClient "HTTP 404"
    // (no colon) -> providers must read clean/no-record, not failure.
    let ip: IpAddr = "8.8.8.8".parse().unwrap();
    let m = MockTransport::new()
        .route("https://api.greynoise.io/v3/community/8.8.8.8", 404, "{}")
        .route("https://internetdb.shodan.io/8.8.8.8", 404, "{}")
        .route("https://rdap.arin.net/registry/ip/8.8.8.8", 404, "{}")
        .route("https://rdap.db.ripe.net/ip/8.8.8.8", 404, "{}")
        .route("https://rdap.apnic.net/ip/8.8.8.8", 404, "{}")
        .route("https://rdap.lacnic.net/rdap/ip/8.8.8.8", 404, "{}")
        .route("https://rdap.afrinic.net/rdap/ip/8.8.8.8", 404, "{}")
        .route(
            "https://api.ipapi.is/?ip=8.8.8.8",
            200,
            r#"{"location":{"country":"United States","country_code":"US"},"is_datacenter":true,"is_proxy":true,"is_vpn":false,"is_tor":false,"is_mobile":false,"is_abuser":true}"#,
        );
    let c = client(m);
    let ctx = providers::Ctx {
        client: &c,
        lang: acheck_i18n::Lang::En,
        deadline: None,
    };
    let get = |k: &str| {
        providers::check_one(
            &ctx,
            providers::PROVIDERS.iter().find(|d| d.key == k).unwrap(),
            ip,
        )
    };
    let gn = get("greynoise");
    assert_eq!(gn["ok"], true, "{gn}");
    assert_eq!(gn["unobserved"], true);
    let sh = get("shodan_idb");
    assert_eq!(sh["ok"], true, "{sh}");
    assert_eq!(sh["no_data"], true);
    let rd = get("rdap");
    // All-404 = definitive no-record, not "rdap lookup failed: HTTP 404".
    assert_eq!(rd["err"], "no rdap record", "{rd}");
    // F-09 ipapi.is flags parsed through.
    let ai = get("ipapiis");
    assert_eq!(ai["hosting"], true, "{ai}");
    assert_eq!(ai["proxy"], true);
    assert_eq!(ai["is_abuser"], true);
    assert!(transport::is_http_status("HTTP 404", 404));
    assert!(transport::is_http_status("HTTP 404: nope", 404));
    assert!(!transport::is_http_status("HTTP 4040", 404));
    assert!(!transport::is_http_status("HTTP 403", 404));
}

#[test]
fn neon10_provider_ip_mismatch_and_edges() {
    // F-24: all 12 sources reject a response echoing another IP.
    let ip: IpAddr = "8.8.8.8".parse().unwrap();
    let m = MockTransport::new()
        .route("https://api.db-ip.com/v2/free/8.8.8.8", 200, r#"{"ipAddress":"1.1.1.1","countryName":"United States","countryCode":"US"}"#)
        .route("https://ipwhois.app/json/8.8.8.8", 200, r#"{"success":true,"ip":"1.1.1.1","country":"United States"}"#)
        .route("https://ip.guide/8.8.8.8", 200, r#"{"ip":"1.1.1.1","network":{},"location":{"country":"United States"}}"#)
        .route("https://get.geojs.io/v1/ip/geo/8.8.8.8.json", 200, r#"{"ip":"1.1.1.1","country":"United States"}"#)
        .route("https://iplocate.io/api/lookup/8.8.8.8", 200, r#"{"ip":"1.1.1.1","country":"United States"}"#)
        .route("https://api.ipquery.io/8.8.8.8", 200, r#"{"ip":"1.1.1.1","location":{"country":"United States"}}"#)
        .route("https://ipapi.co/8.8.8.8/json/", 200, r#"{"ip":"1.1.1.1","country_name":"United States"}"#)
        .route("https://api.2ip.io/8.8.8.8", 200, r#"{"ip":"1.1.1.1","country":"United States"}"#)
        .route("https://otx.alienvault.com/api/v1/indicators/IPv4/8.8.8.8/general", 200, r#"{"indicator":"1.1.1.1","reputation":1}"#)
        .route("https://api.country.is/8.8.8.8", 200, r#"{"ip":"1.1.1.1","country":"US"}"#)
        .route("https://free.freeipapi.com/api/v1/json/8.8.8.8", 200, r#"{"ipAddress":"1.1.1.1","countryName":"United States","isProxy":false}"#)
        .route("https://api.ipapi.is/?ip=8.8.8.8", 200, r#"{"ip":"1.1.1.1","location":{"country":"United States","country_code":"US"}}"#)
        .route("https://api.blocklist.de/api.php?ip=8.8.8.8", 200, "Attacks: 3<BR>REPORTS: 2<BR/>")
        .route("https://api.hackertarget.com/geoip/?q=8.8.8.8", 200, "Country: United States\nCountry: Germany\nState: CA\nCity: MV\n")
        .route("https://api.hackertarget.com/aslookup/?q=8.8.8.8", 200, "\"1.1.1.1\",\"13335\",\"1.1.1.0/24\",\"WRONG\"\n\"8.8.8.8\",\"15169\",\"8.8.8.0/24\",\"GOOGLE\"\n");
    let c = client(m);
    let ctx = providers::Ctx {
        client: &c,
        lang: acheck_i18n::Lang::En,
        deadline: None,
    };
    let get = |k: &str| {
        providers::check_one(
            &ctx,
            providers::PROVIDERS.iter().find(|d| d.key == k).unwrap(),
            ip,
        )
    };
    for k in [
        "dbip",
        "ipwhoisapp",
        "ipguide",
        "geojs",
        "iplocate",
        "ipquery",
        "ipapico",
        "twoip",
        "otx",
        "countryis",
        "freeipapi",
        "ipapiis",
    ] {
        assert_eq!(
            get(k)["ok"],
            false,
            "{k} must reject ip mismatch: {}",
            get(k)
        );
    }
    // F-34 blocklistde case-insensitive, hackertarget first-row + IP row.
    assert_eq!(get("blocklistde")["attacks"], 3);
    assert_eq!(get("blocklistde")["reports"], 2);
    let ht = get("hackertarget");
    assert_eq!(ht["country"], "United States");
    assert_eq!(ht["asn"], 15169);
    assert_eq!(ht["netname"], "GOOGLE");
    // F-33 CNAME-only answer is not a valid A resolution.
    let q = dns::build_query(0x1234, "google.com", dns::QTYPE_A).unwrap();
    let mut resp = q.clone();
    resp[2] = 0x81;
    resp[3] = 0x80;
    resp[6] = 0;
    resp[7] = 1;
    // CNAME answer pointing at root-ish name via pointer to question
    resp.extend_from_slice(&[0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xC0, 0x0C]);
    assert!(!dns::dns_test_ok(&resp, 0x1234, &q));
}

#[test]
fn leg_a_audit_regressions_20261219() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let ip: IpAddr = "8.8.8.8".parse().unwrap();
    let def = providers::PROVIDERS
        .iter()
        .find(|d| d.key == "scamalytics")
        .unwrap();
    let scam = |body: &str| {
        let c = client(MockTransport::new().route("https://scamalytics.com/ip/8.8.8.8", 200, body));
        let ctx = providers::Ctx {
            client: &c,
            lang: acheck_i18n::Lang::En,
            deadline: None,
        };
        providers::check_one(&ctx, def, ip)
    };
    // H-1: crafted page (20k '{' + 20k "score") must stay linear;
    // the quadratic version took 2.66s in release at this size.
    let mut big = "{".repeat(20_000);
    big.push_str(&"\"score\":1,".repeat(20_000));
    let t0 = std::time::Instant::now();
    assert_eq!(scam(&big)["ok"], false);
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "H-1 {:?}",
        t0.elapsed()
    );
    // H-1 semantics preserved: nested fraud+score accepted, fraud
    // after the enclosing pair closes does not count.
    assert_eq!(scam(r#"{"fraud":1,"x":{"score":42}}"#)["fraud_score"], 42);
    assert_eq!(scam(r#"{"score":42} fraud nearby"#)["ok"], false);

    // M-2: concurrent same-key failure is shared: one upstream
    // call, every waiter gets the leader's error within budget.
    struct FailSlow {
        calls: AtomicUsize,
    }
    impl transport::Transport for FailSlow {
        fn get(&self, _r: &transport::HttpRequest) -> Result<transport::HttpResponse, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(200));
            Err("boom".into())
        }
    }
    let c = std::sync::Arc::new(HttpClient::new(FailSlow {
        calls: AtomicUsize::new(0),
    }));
    let t0 = std::time::Instant::now();
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let c = c.clone();
            std::thread::spawn(move || {
                let mut r = transport::HttpRequest::get("https://example.invalid/");
                r.attempts = 1;
                r.timeout = Duration::from_millis(500);
                c.get(&r).err()
            })
        })
        .collect();
    for h in handles {
        assert_eq!(h.join().unwrap(), Some("boom".to_string()));
    }
    assert_eq!(c.inner.calls.load(Ordering::SeqCst), 1, "M-2 calls");
    assert!(
        t0.elapsed() < Duration::from_millis(500),
        "M-2 {:?}",
        t0.elapsed()
    );

    // L-2: 101 is not a success and is not cached.
    let c = client(MockTransport::new().route("https://example.invalid/", 101, "switching"));
    let mut r = transport::HttpRequest::get("https://example.invalid/");
    r.attempts = 1;
    assert!(c.get(&r).is_err());
    assert!(c.get(&r).is_err());
    assert_eq!(c.inner.seen_urls().len(), 2, "L-2 must not cache 101");

    // M-4: PBL hit is not clean.
    struct PblResolver;
    impl dns::Resolver for PblResolver {
        fn query(&self, domain: &str, _t: u16) -> Option<Vec<String>> {
            if domain.ends_with("zen.spamhaus.org") {
                Some(vec!["127.0.0.10".into()])
            } else {
                Some(vec![])
            }
        }
    }
    let bl = mail::check_dnsbl(&PblResolver, "8.8.4.4".parse().unwrap());
    assert_eq!((bl.total, bl.marked, bl.clean), (29, 0, 28));
    assert_eq!(bl.pbl, vec!["zen.spamhaus.org".to_string()]);

    // L-1: reason iff down_mbps is None.
    let rows = speed::regional_run(4, |_, _, allot| (Some(10.0), allot, 0.0));
    assert!(rows
        .iter()
        .all(|r| r.down_mbps.is_none() && r.down_reason == Some("invalid_secs")));
    let rows = speed::regional_run(4, |_, _, allot| (None, allot, 1.0));
    assert!(rows
        .iter()
        .all(|r| r.down_mbps.is_some() && r.down_reason.is_none()));

    // L-3: many comments/templates stay linear; challenge markers
    // inside comments/templates do not count, outside do.
    let mut page = "<!-- captcha -->".repeat(20_000);
    page.push_str("hello");
    let t0 = std::time::Instant::now();
    assert!(!streaming::body_is_challenge(&page));
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "L-3 {:?}",
        t0.elapsed()
    );
    assert!(streaming::body_is_challenge(
        "<!--x-->captcha <template>turnstile</template>"
    ));
    assert!(!streaming::body_is_challenge(
        "<template>captcha</template>hello"
    ));
}

#[test]
fn freeipapi_v1_endpoint_fields_20261219() {
    // Old /api/json/ path died (2026-12-19 live probe: disconnect);
    // /api/v1/json/ returns same field names, asn as string.
    let ip: IpAddr = "8.8.8.8".parse().unwrap();
    let body = r#"{"ipVersion":4,"ipAddress":"8.8.8.8","countryName":"United States","countryCode":"US","cityName":"Mountain View","asn":"15169","asnOrganization":"GOOGLE","isProxy":false}"#;
    let m = MockTransport::new().route("https://free.freeipapi.com/api/v1/json/8.8.8.8", 200, body);
    let c = client(m);
    let ctx = providers::Ctx {
        client: &c,
        lang: acheck_i18n::Lang::En,
        deadline: None,
    };
    let def = providers::PROVIDERS
        .iter()
        .find(|d| d.key == "freeipapi")
        .unwrap();
    assert!(def.urls.iter().all(|u| u.contains("/api/v1/json/")));
    let v = providers::check_one(&ctx, def, ip);
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["country"], "United States");
    assert_eq!(v["country_code"], "US");
    assert_eq!(v["city"], "Mountain View");
    assert_eq!(v["proxy"], false);
    assert_eq!(v["asn"], 15169, "{v}");
}

#[test]
fn freeipapi_dead_backup_removed_20261224() {
    // Backup host freeipapi.com/api/v1/ is dead (2026-12-24 probe: 404;
    // official free path is only free.freeipapi.com). It must not be
    // called, and its 404 must not mask the primary error.
    let ip: IpAddr = "8.8.8.8".parse().unwrap();
    let m = MockTransport::new()
        .route(
            "https://free.freeipapi.com/api/v1/json/8.8.8.8",
            429,
            "rate limited",
        )
        .route(
            "https://freeipapi.com/api/v1/json/8.8.8.8",
            404,
            "not found",
        );
    let c = client(m);
    let ctx = providers::Ctx {
        client: &c,
        lang: acheck_i18n::Lang::En,
        deadline: None,
    };
    let def = providers::PROVIDERS
        .iter()
        .find(|d| d.key == "freeipapi")
        .unwrap();
    assert_eq!(def.urls, ["https://free.freeipapi.com/api/v1/json/{ip}"]);
    let v = providers::check_one(&ctx, def, ip);
    assert_eq!(v["ok"], false, "{v}");
    assert!(
        v["err"].as_str().unwrap_or("").contains("429"),
        "primary error masked: {v}"
    );
}

#[test]
fn leg_audit_20261223_dns_and_tcp_sent() {
    // tcp: sent/loss reflect attempts, not scheduled count.
    let s = tcp_ping::stats_from_samples(&[10.0], 20, 3, 100.0, None);
    assert_eq!(s.sent, 3);
    assert_eq!(s.loss_pct, Some(66.7));
    // DNS: build response google.com CNAME target + A at CNAME owner.
    let q = dns::build_query(7, "google.com", dns::QTYPE_A).unwrap();
    let mut resp = q.clone();
    resp[2] = 0x81;
    resp[3] = 0x80;
    resp[6] = 0;
    resp[7] = 2; // ancount 2
                 // answer1: ptr to qname, CNAME, IN, ttl 60, rdata target.example
    resp.extend_from_slice(&[0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60]);
    let tgt = b"\x06target\x07example\x00";
    resp.extend_from_slice(&(tgt.len() as u16).to_be_bytes());
    resp.extend_from_slice(tgt);
    // answer2: A at qname (CNAME owner) -> must be rejected
    resp.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 1]);
    assert!(dns::validate_response(&resp, 7, &q).is_none());
    // embedded dot / invalid utf8 labels rejected by decode_name via parse:
    // single label "google.com" as question echo must not match.
    let mut resp2 = q.clone();
    resp2[2] = 0x81;
    resp2[3] = 0x80;
    resp2[6] = 0;
    resp2[7] = 0;
    // overwrite question name with one 10-byte label google.com + root
    let qend = 12 + 8 + 4; // 7+1 google, 3+1 com, root =13? compute below
    let _ = qend;
    let mut pkt = resp2[..12].to_vec();
    pkt.push(10);
    pkt.extend_from_slice(b"google.com");
    pkt.push(0);
    pkt.extend_from_slice(&[0, 1, 0, 1]);
    assert!(dns::validate_response(&pkt, 7, &q).is_none());
    // CNAME rdata with trailing junk: malformed, not accepted text.
    let mut resp3 = q.clone();
    resp3[2] = 0x81;
    resp3[3] = 0x80;
    resp3[6] = 0;
    resp3[7] = 1;
    resp3.extend_from_slice(&[0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, 5]);
    resp3.extend_from_slice(&[0xc0, 0x0c, 9, 9, 9]);
    let r = dns::validate_response(&resp3, 7, &q).expect("framing ok");
    assert!(r.answers[0].malformed && r.answers[0].text.is_none());
}

#[test]
fn leg_audit_20261223_transport_batch() {
    use transport::decode_body;
    // quoted note must not override charset
    assert_eq!(
        decode_body(
            "é".as_bytes(),
            r#"text/html; note="a\";charset=iso-8859-1""#
        ),
        "é"
    );
    // python cp1252 undefined byte
    assert_eq!(
        decode_body(&[0x81], "text/html; charset=windows-1252"),
        "\u{fffd}"
    );
    // %+a is not percent-encoding
    let n = batch::parse_node_line("socks5://user%+a:pass@host.example:1080").unwrap();
    assert_eq!(n.user.as_deref(), Some("user%+a"));
    // credential-like host masked in label; bidi isolate rejected
    let nd = batch::Node {
        host: "user@secret".into(),
        port: 1080,
        proto: "tcp",
        user: None,
        pass: None,
    };
    assert!(!batch::node_label(&nd).contains("secret"));
    assert!(batch::parse_node_line("ho\u{2066}st.example:1080").is_none());
}

#[test]
fn leg_audit_20261223_streaming() {
    // quote-aware tag strip: attribute phrase must not leak
    let v = streaming::visible_text("<div data-x=\"a > not available in your country\">ok</div>");
    assert!(!v.contains("not available"), "{v}");
    // script close inside attribute
    let v = streaming::visible_text("<script data-x=\"</script>\">secret phrase</script>hello");
    assert!(!v.contains("secret"), "{v}");
    assert!(v.contains("hello"));
    // title entity + close-tag whitespace
    assert!(streaming::title_or_h1_contains(
        "<title>Access&nbsp;Denied</title>",
        "access denied"
    ));
    assert!(streaming::title_or_h1_contains(
        "<h1>Access denied</h1 >",
        "access denied"
    ));
    // comment-heavy body stays fast (linear scan)
    let body = "<!--x-->".repeat(50_000) + "hello";
    let t0 = std::time::Instant::now();
    assert!(streaming::visible_text(&body).contains("hello"));
    assert!(
        t0.elapsed() < std::time::Duration::from_secs(2),
        "{:?}",
        t0.elapsed()
    );
}

#[test]
fn neon_b_mailspike_z_code_table() {
    // Official mailspike usage: z.mailspike.net always answers
    // 127.0.0.2 when listed; rep codes (.10-.20) belong to
    // rep.mailspike.net and must not count as a z listing.
    assert_eq!(
        mail::classify_dnsbl("z.mailspike.net", Some(&["127.0.0.2".into()])),
        mail::DnsblVerdict::Listed
    );
    for code in ["127.0.0.10", "127.0.0.15", "127.0.0.20"] {
        assert_eq!(
            mail::classify_dnsbl("z.mailspike.net", Some(&[code.into()])),
            mail::DnsblVerdict::Unknown,
            "{code}"
        );
    }
}

#[test]
fn neon_b_connect_host_refuses_non_public() {
    // MX hostnames are resolver-controlled: a loopback/private
    // answer must never be connected to (SSRF / false port-25).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let e = mail::connect_host("127.0.0.1", port, Duration::from_secs(2), 4)
        .expect_err("loopback connect must be refused");
    assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}");
    for host in ["10.0.0.1", "169.254.169.254", "::1"] {
        let e = mail::connect_host(host, 25, Duration::from_millis(200), 0)
            .expect_err("non-public connect must be refused");
        assert_eq!(
            e.kind(),
            std::io::ErrorKind::PermissionDenied,
            "{host}: {e}"
        );
    }
    // Hostname form: localhost resolves to loopback; the guard
    // must re-check resolved addresses, not just literals, and
    // the listener must never see a connection.
    listener.set_nonblocking(true).unwrap();
    let e = mail::connect_host("localhost", port, Duration::from_secs(2), 0)
        .expect_err("localhost MX must be refused");
    assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}");
    assert!(listener.accept().is_err(), "listener was connected to");
}

#[test]
fn neon_b_retry_after_huge_date_no_overflow_no_retry() {
    struct Ra(std::sync::atomic::AtomicUsize);
    impl transport::Transport for Ra {
        fn get(&self, _req: &transport::HttpRequest) -> Result<transport::HttpResponse, String> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(transport::HttpResponse {
                status: 429,
                final_url: "https://example.invalid/".into(),
                headers: vec![(
                    "retry-after".into(),
                    "Wed, 01 Jan 99999999999999999 00:00:00 GMT".into(),
                )],
                body: Vec::new().into(),
                complete: true,
                cache_gen: 0,
            })
        }
    }
    let mut hc = HttpClient::new(Ra(std::sync::atomic::AtomicUsize::new(0)));
    hc.retry_sleep = Duration::ZERO;
    let mut req = transport::HttpRequest::get("https://example.invalid/");
    req.use_cache = false;
    req.attempts = 3;
    let r = hc.get(&req);
    assert_eq!(r.unwrap_err(), "HTTP 429");
    assert_eq!(hc.inner.0.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn neon_b_timeout_retry_stays_in_budget() {
    struct SlowErr(std::sync::atomic::AtomicUsize);
    impl transport::Transport for SlowErr {
        fn get(&self, req: &transport::HttpRequest) -> Result<transport::HttpResponse, String> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::thread::sleep(req.timeout);
            Err("timed out".into())
        }
    }
    let mut hc = HttpClient::new(SlowErr(std::sync::atomic::AtomicUsize::new(0)));
    hc.retry_sleep = Duration::from_millis(10);
    let mut req = transport::HttpRequest::get("https://example.invalid/");
    req.use_cache = false;
    // 200ms timeout: scheduling slack on a loaded CI runner
    // (macos 2026-12-24) ate a 60ms budget whole and the retry
    // never fired; the mechanism under test is budget capping,
    // not the absolute scale.
    req.timeout = Duration::from_millis(200);
    req.attempts = 2;
    let t0 = std::time::Instant::now();
    assert!(hc.get(&req).is_err());
    // attempts*timeout + one sleep = 410ms budget; generous slack.
    assert!(
        t0.elapsed() < Duration::from_millis(800),
        "{:?}",
        t0.elapsed()
    );
    assert_eq!(hc.inner.0.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[test]
fn neon_b_mx_private_answer_is_unknown_not_blocked() {
    // Literal private MX host: deterministic policy refusal.
    struct MxLiteral;
    impl dns::Resolver for MxLiteral {
        fn query(&self, _d: &str, _t: u16) -> Option<Vec<String>> {
            Some(vec!["10 127.0.0.1".into()])
        }
    }
    assert_eq!(
        mail::check_mx_port25(&MxLiteral, "gmail.com", Duration::from_secs(1), 4),
        None
    );
}

#[test]
fn neon_d_rdap_five_rirs_and_scamalytics_fraud_score() {
    // APNIC-held IP: ARIN/RIPE 404, APNIC answers. Only two RIRs
    // were queried, so APAC/LatAm/Africa records were missed
    // whenever ARIN did not redirect.
    let ip: IpAddr = "1.1.1.1".parse().unwrap();
    let m = MockTransport::new()
        .route("https://rdap.arin.net/registry/ip/1.1.1.1", 404, "{}")
        .route("https://rdap.db.ripe.net/ip/1.1.1.1", 404, "{}")
        .route(
            "https://rdap.apnic.net/ip/1.1.1.1",
            200,
            r#"{"name":"APNIC-LABS","country":"AU","startAddress":"1.1.1.0","endAddress":"1.1.1.255","entities":[]}"#,
        );
    let c = client(m);
    let ctx = providers::Ctx {
        client: &c,
        lang: acheck_i18n::Lang::En,
        deadline: None,
    };
    let def = providers::PROVIDERS
        .iter()
        .find(|d| d.key == "rdap")
        .unwrap();
    let v = providers::check_one(&ctx, def, ip);
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["country"], "AU");
    // fraud_score spelling: neither the "score" needle nor the
    // word-bounded "fraud" matched it.
    let m2 = MockTransport::new().route(
        "https://scamalytics.com/ip/8.8.8.8",
        200,
        r#"{"fraud_score": 42, "risk": "medium"}"#,
    );
    let c2 = client(m2);
    let ctx2 = providers::Ctx {
        client: &c2,
        lang: acheck_i18n::Lang::En,
        deadline: None,
    };
    let def2 = providers::PROVIDERS
        .iter()
        .find(|d| d.key == "scamalytics")
        .unwrap();
    let ip2: IpAddr = "8.8.8.8".parse().unwrap();
    assert_eq!(providers::check_one(&ctx2, def2, ip2)["fraud_score"], 42);
}

#[test]
fn neon_d_streaming_chatgpt_loc_tag_boundary() {
    // loc=ZZ/XX is not a country: no second probe, no [ZZ] tag.
    let svc = streaming::SERVICES
        .iter()
        .find(|s| s.key == "chatgpt")
        .unwrap();
    for loc in ["ZZ", "XX", "T1"] {
        let p = streaming::Probe {
            status: Some(200),
            final_url: "https://chatgpt.com/cdn-cgi/trace".into(),
            body: format!("fl=1\nloc={loc}\n"),
            complete: true,
            headers: vec![],
            redirect_rejected: false,
        };
        assert!(!streaming::needs_second(svc, &p), "loc={loc}");
        let (st, tag) = streaming::classify(svc, &p, None, "Orig");
        assert_eq!(st, streaming::Unlock::Unknown, "loc={loc}");
        assert!(tag.is_empty(), "loc={loc} tag={tag}");
    }
    // Real loc still goes to second probe.
    let p = streaming::Probe {
        status: Some(200),
        final_url: "https://chatgpt.com/cdn-cgi/trace".into(),
        body: "loc=US\n".into(),
        complete: true,
        headers: vec![],
        redirect_rejected: false,
    };
    assert!(streaming::needs_second(svc, &p));
}

#[test]
fn neon_d_singleflight_auth_cache_isolation() {
    // Different Authorization values must not share a cache entry;
    // identical ones must (singleflight/cache still collapses).
    let url = "https://example.com/x";
    let m = MockTransport::new().route(url, 200, "ok");
    let c = client(m);
    let mk = |auth: &str| {
        let mut r = transport::HttpRequest::get(url);
        r.headers.push(("Authorization".into(), auth.into()));
        r
    };
    c.get(&mk("Bearer aaa")).unwrap();
    c.get(&mk("Bearer aaa")).unwrap();
    assert_eq!(c.inner.seen_urls().len(), 1);
    c.get(&mk("Bearer bbb")).unwrap();
    assert_eq!(c.inner.seen_urls().len(), 2);
}

#[test]
fn sweep_ds1_network() {
    use streaming::Unlock::*;
    // ChatGPT second probe: 404 from a foreign final host is
    // Unknown, never Blocked; same status on openai.com blocks.
    let svc = streaming::SERVICES
        .iter()
        .find(|s| s.key == "chatgpt")
        .unwrap();
    let p = probe(200, "https://chatgpt.com/cdn-cgi/trace", "loc=US\n");
    for (url, want) in [
        ("https://captive-portal.example.net/", Unknown),
        ("https://api.openai.com/v1/models", Blocked),
    ] {
        let q = probe(404, url, "not found");
        assert_eq!(
            streaming::classify(svc, &p, Some(&q), "Orig").0,
            want,
            "{url}"
        );
    }
    // Reddit negation flood stays linear.
    let svc = streaming::SERVICES
        .iter()
        .find(|s| s.key == "reddit")
        .unwrap();
    let body = format!("<title>{}</title>", "not blocked ".repeat(60_000));
    let t0 = std::time::Instant::now();
    let p = probe(200, "https://www.reddit.com/", &body);
    assert_eq!(streaming::classify(svc, &p, None, "Orig").0, Unlocked);
    assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
    // Hidden-strip boundaries: custom element and attribute
    // "<script>" keep visible text; real script still dropped.
    let v = streaming::visible_text("<script-widget>Blocked</script-widget>hello");
    assert!(v.contains("blocked"), "{v}");
    let v = streaming::visible_text("<div title=\"<script>\">Blocked</div>hello");
    assert!(v.contains("blocked"), "{v}");
    let v = streaming::visible_text("<script>secret</script>hello");
    assert!(!v.contains("secret") && v.contains("hello"), "{v}");
    // Batch Cf format controls rejected / stripped from labels.
    assert!(batch::parse_node_line("a\u{061c}b.example:1080").is_none());
    assert!(batch::parse_node_line("a\u{e0041}b.example:1080").is_none());
    // Charset aliases + quoted-pair smuggling.
    assert_eq!(
        transport::decode_body(&[0x80], "text/html; charset=ANSI_X3.4-1968"),
        "\u{fffd}"
    );
    assert_eq!(
        transport::decode_body(&[0x80], "text/html; charset=iso_8859-1:1987"),
        "\u{80}"
    );
    assert_eq!(
        transport::decode_body(&[0x80], r#"text/html; note="a\";charset=iso-8859-1""#),
        "\u{fffd}"
    );
    // proxycheck country name/code land in the right fields;
    // anonymous-only risk is gated to 0 at parse time.
    let ip: IpAddr = "8.8.8.8".parse().unwrap();
    let m = MockTransport::new().route(
        "https://proxycheck.io/v3/8.8.8.8",
        200,
        r#"{"status":"ok","8.8.8.8":{"detections":{"proxy":false,"anonymous":true,"risk":100,"confidence":10},"network":{"asn":"AS15169","provider":"Google"},"location":{"city_name":"Ashburn","country_name":"United States","country_code":"US"}}}"#,
    );
    let c = client(m);
    let ctx = providers::Ctx {
        client: &c,
        lang: acheck_i18n::Lang::En,
        deadline: None,
    };
    let def = providers::PROVIDERS
        .iter()
        .find(|d| d.key == "proxycheck")
        .unwrap();
    let v = providers::check_one(&ctx, def, ip);
    assert_eq!(v["country"], "United States", "{v}");
    assert_eq!(v["country_code"], "US", "{v}");
    assert_eq!(v["risk"], 0, "{v}");
    // RDAP cross-family range must not claim the record; the
    // next RIR (RIPE) with a covering range wins.
    let m = MockTransport::new()
        .route(
            "https://rdap.arin.net/registry/ip/8.8.8.8",
            200,
            r#"{"name":"FOREIGN","country":"ZZ","startAddress":"0.0.0.0","endAddress":"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff","entities":[]}"#,
        )
        .route(
            "https://rdap.db.ripe.net/ip/8.8.8.8",
            200,
            r#"{"name":"REAL","country":"US","startAddress":"8.8.8.0","endAddress":"8.8.8.255","entities":[]}"#,
        );
    let c = client(m);
    let ctx = providers::Ctx {
        client: &c,
        lang: acheck_i18n::Lang::En,
        deadline: None,
    };
    let def = providers::PROVIDERS
        .iter()
        .find(|d| d.key == "rdap")
        .unwrap();
    let v = providers::check_one(&ctx, def, ip);
    assert_eq!(v["netname"], "REAL", "{v}");
    // LACNIC and AFRINIC are really queried (404 chain).
    for (hit, name) in [
        ("https://rdap.lacnic.net/rdap/ip/8.8.8.8", "LACNIC-REC"),
        ("https://rdap.afrinic.net/rdap/ip/8.8.8.8", "AFRINIC-REC"),
    ] {
        let mut m = MockTransport::new()
            .route("https://rdap.arin.net/registry/ip/8.8.8.8", 404, "{}")
            .route("https://rdap.db.ripe.net/ip/8.8.8.8", 404, "{}")
            .route("https://rdap.apnic.net/ip/8.8.8.8", 404, "{}");
        if name == "AFRINIC-REC" {
            m = m.route("https://rdap.lacnic.net/rdap/ip/8.8.8.8", 404, "{}");
        }
        let body = format!(
            r#"{{"name":"{name}","country":"US","startAddress":"8.8.8.0","endAddress":"8.8.8.255","entities":[]}}"#
        );
        let m = m.route(hit, 200, &body);
        let c = client(m);
        let ctx = providers::Ctx {
            client: &c,
            lang: acheck_i18n::Lang::En,
            deadline: None,
        };
        let v = providers::check_one(&ctx, def, ip);
        assert_eq!(v["netname"], name, "{v}");
    }
    // MX DNS failure is inconclusive (InvalidData), never a
    // definitive TCP refusal: zero budget makes resolve_timed
    // fail deterministically (a real NXDOMAIN name is not
    // portable under TUN fake-IP resolvers).
    let e = mail::connect_host("mx.example.com", 25, Duration::ZERO, 4)
        .expect_err("zero-budget resolve must fail");
    assert_eq!(e.kind(), std::io::ErrorKind::InvalidData, "{e}");
    // SOCKS label-too-long proxy host counts as tcp_dead.
    let long = "a".repeat(70);
    let r = socks::socks5_probe(&long, 1080, None, None, Duration::from_secs(2));
    assert!(r.tcp_dead, "{r:?}");
    // strip_tags flood via scamalytics parse stays fast.
    let body = format!("{}<div>Fraud Score: 42</div>", "<a".repeat(200_000));
    let m = MockTransport::new().route("https://scamalytics.com/ip/8.8.8.8", 200, &body);
    let c = client(m);
    let ctx = providers::Ctx {
        client: &c,
        lang: acheck_i18n::Lang::En,
        deadline: None,
    };
    let def = providers::PROVIDERS
        .iter()
        .find(|d| d.key == "scamalytics")
        .unwrap();
    let t0 = std::time::Instant::now();
    let v = providers::check_one(&ctx, def, ip);
    assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
    assert_eq!(v["ok"], true, "{v}");
}

#[test]
fn neon_final_bracket_ipv4_rejected_ipv6_display() {
    // Brackets are IPv6-literal syntax only.
    assert_eq!(batch::parse_host_port_strict("[1.2.3.4]:1080"), None);
    assert!(batch::parse_node_line("socks5://[1.2.3.4]:1080").is_none());
    assert!(batch::parse_node_line("[1.2.3.4]:1080").is_none());
    assert_eq!(
        batch::parse_host_port_strict("[::1]:1080"),
        Some(("::1".into(), 1080))
    );
    assert_eq!(
        batch::parse_host_port_strict("[::ffff:1.2.3.4]:1080"),
        Some(("::ffff:1.2.3.4".into(), 1080))
    );
    // Display regains brackets (round-trips through the parser).
    assert_eq!(batch::host_port_display("::1", 1080), "[::1]:1080");
    assert_eq!(
        batch::host_port_display("127.0.0.1", 1080),
        "127.0.0.1:1080"
    );
    assert_eq!(
        batch::host_port_display("example.com", 1080),
        "example.com:1080"
    );
    assert_eq!(
        batch::parse_host_port_strict(&batch::host_port_display("::1", 1080)),
        Some(("::1".into(), 1080))
    );
}
