use crate::adb::{parse_adb_devices_table, parse_ui_nodes, prefer_alias};
use crate::billing::{
    build_plan_a_launch_message, build_pro_launch_message, library_row_to_purchase,
    matching_bundle_tokens, months_label, period_to_months, plan_a_state_path,
    record_purchase_in_state, select_deferred_strip_purchase, select_free_trials,
    select_regular_offer, select_stage_purchase, PlanAStage, PricingPhase, PurchaseRecord,
    RawOfferRow,
};
use crate::catalog::{parse_catalog_str, shared_catalog, EMBEDDED_CATALOG_JSON};
use crate::history::{latest_history, read_history, record_history};
use crate::security::{
    account_picker_options, is_valid_email, is_valid_serial, lookup_message, mask_email,
    redact_diagnostic,
};
use crate::sku_check::{format_micros, sanitize_offers, validate_skus};
use std::collections::{HashMap, HashSet};

#[test]
fn catalog_validates_embedded_and_rejects_legacy_checkout() {
    let cat = parse_catalog_str(EMBEDDED_CATALOG_JSON).expect("embedded catalog should parse");
    assert_eq!(cat.plan_a_base, "g1.30gb");
    assert_eq!(cat.plan_a_gmail_addon, "g1.workspace_addon");
    assert_eq!(cat.plan_a_ultra, "g1.ai.pro");
    assert!(cat.pro_trial_products.contains(&cat.pro_15_month_product));

    let mut invalid: serde_json::Value = serde_json::from_str(EMBEDDED_CATALOG_JSON).unwrap();
    invalid
        .as_object_mut()
        .unwrap()
        .insert("pro_checkout".to_string(), serde_json::json!({}));
    assert!(parse_catalog_str(&invalid.to_string()).is_err());
}

#[test]
fn security_masks_emails_and_redacts_diagnostics() {
    assert_eq!(mask_email("alice@gmail.com"), "al***@gmail.com");
    assert_eq!(mask_email("ab@gmail.com"), "***@gmail.com");
    assert_eq!(mask_email("not-an-email"), "Not detected");

    assert!(is_valid_email("user.name+1@example.com"));
    assert!(!is_valid_email("bad email@example.com"));
    assert!(is_valid_serial("emulator-5554"));
    assert!(is_valid_serial("127.0.0.1:16384"));
    assert!(!is_valid_serial("-leading-dash"));

    let opts = account_picker_options(&[
        "alice@gmail.com".to_string(),
        "alicia@gmail.com".to_string(),
        "bob@gmail.com".to_string(),
    ]);
    assert_eq!(opts.len(), 3);
    assert!(opts[0].0.contains("al***e@gmail.com"));
    assert!(opts[1].0.contains("al***a@gmail.com"));

    let redacted = redact_diagnostic(
        "Connected ADB device: emulator-5554 for alice@gmail.com",
        Some("emulator-5554"),
    );
    assert!(!redacted.contains("alice@gmail.com"));
    assert!(!redacted.contains("emulator-5554"));
    assert!(redacted.contains("[account hidden]"));
    assert!(redacted.contains("[device hidden]"));
    assert!(lookup_message("plan_a_initial_required").is_some());
}

#[test]
fn pro_trials_filters_zero_first_phase_and_sorts_shortest_first() {
    let rows = vec![
        RawOfferRow {
            product: "g1.2tb.ai.15months_eft".into(),
            id: "eft-15months".into(),
            token: "secret-tok-15".into(),
            title: "15m".into(),
            base_plan: "".into(),
            phases: vec![PricingPhase {
                micros: "0".into(),
                period: "P1Y3M".into(),
                cycles: Some(1),
                formatted: "$0".into(),
                currency: "USD".into(),
            }],
        },
        RawOfferRow {
            product: "g1.2tb.ai.2months_eft".into(),
            id: "eft-2months".into(),
            token: "secret-tok-2".into(),
            title: "2m".into(),
            base_plan: "".into(),
            phases: vec![PricingPhase {
                micros: "0".into(),
                period: "P2M".into(),
                cycles: Some(1),
                formatted: "$0".into(),
                currency: "USD".into(),
            }],
        },
        RawOfferRow {
            product: "g1.2tb.ai.3months_eft".into(),
            id: "paid-3m".into(),
            token: "secret-tok-paid".into(),
            title: "3m".into(),
            base_plan: "".into(),
            phases: vec![PricingPhase {
                micros: "19990000".into(),
                period: "P3M".into(),
                cycles: Some(1),
                formatted: "$19.99".into(),
                currency: "USD".into(),
            }],
        },
        RawOfferRow {
            product: "g1.unknown.sku".into(),
            id: "unknown".into(),
            token: "secret-tok-unk".into(),
            title: "unk".into(),
            base_plan: "".into(),
            phases: vec![PricingPhase {
                micros: "0".into(),
                period: "P1M".into(),
                cycles: Some(1),
                formatted: "$0".into(),
                currency: "USD".into(),
            }],
        },
    ];

    let trials = select_free_trials(&rows);
    assert_eq!(trials.len(), 2);
    assert_eq!(trials[0].product, "g1.2tb.ai.2months_eft");
    assert_eq!(trials[1].product, "g1.2tb.ai.15months_eft");
    assert_eq!(period_to_months("P1Y3M"), 15.0);
    assert_eq!(months_label(12.0), "12 months (1 years)");

    let msg = build_pro_launch_message(&trials);
    assert_eq!(msg["stage"], "stack-trials");
    assert_eq!(msg["items"].as_array().unwrap().len(), 2);
}

#[test]
fn plan_a_offers_and_bundle_matching_behave_accurately() {
    let cat = shared_catalog();
    let offers = vec![
        RawOfferRow {
            product: cat.plan_a_base.clone(),
            id: "".into(),
            token: "tok-base".into(),
            title: "30 GB".into(),
            base_plan: "monthly".into(),
            phases: vec![PricingPhase {
                micros: "890000".into(),
                period: "P1M".into(),
                cycles: None,
                formatted: "$0.89".into(),
                currency: "USD".into(),
            }],
        },
        RawOfferRow {
            product: cat.plan_a_gmail_addon.clone(),
            id: "".into(),
            token: "tok-gmail".into(),
            title: "Gmail".into(),
            base_plan: "monthly".into(),
            phases: vec![PricingPhase {
                micros: "2000000".into(),
                period: "P1M".into(),
                cycles: None,
                formatted: "$2.00".into(),
                currency: "USD".into(),
            }],
        },
        RawOfferRow {
            product: cat.plan_a_ultra.clone(),
            id: "".into(),
            token: "tok-ultra".into(),
            title: "Ultra".into(),
            base_plan: "monthly".into(),
            phases: vec![PricingPhase {
                micros: "249990000".into(),
                period: "P1M".into(),
                cycles: None,
                formatted: "$249.99".into(),
                currency: "USD".into(),
            }],
        },
    ];

    assert_eq!(
        select_regular_offer(&offers, &cat.plan_a_base).unwrap().token,
        "tok-base"
    );

    let (init_msg, init_toks, _) =
        build_plan_a_launch_message(PlanAStage::Initial, &offers, "").unwrap();
    assert_eq!(init_msg["stage"], "initial");
    assert_eq!(init_toks.len(), 2);

    assert!(build_plan_a_launch_message(PlanAStage::AddUltra, &offers, "").is_err());
    let (add_msg, _, _) =
        build_plan_a_launch_message(PlanAStage::AddUltra, &offers, "old-tok").unwrap();
    assert_eq!(add_msg["items"][0]["keep"], true);
    assert_eq!(add_msg["items"][1]["replaceFrom"], cat.plan_a_gmail_addon);

    let (strip_msg, _, _) =
        build_plan_a_launch_message(PlanAStage::StripBase, &offers, "old-tok-2").unwrap();
    assert_eq!(strip_msg["items"][0]["product"], cat.plan_a_ultra);
    assert_eq!(strip_msg["items"][0]["keep"], true);

    let purchases = vec![PurchaseRecord {
        products: vec![cat.plan_a_base.clone(), cat.plan_a_gmail_addon.clone()],
        purchase_token: "tok-bundle-1".into(),
        purchase_time: 100,
        purchase_state: 1,
        acknowledged: true,
        order_id: "GPA.1".into(),
    }];
    let matches = matching_bundle_tokens(&purchases, PlanAStage::AddUltra);
    assert_eq!(matches.len(), 1);
    assert!(matches.contains("tok-bundle-1"));

    let prev: HashSet<String> = ["old".to_string()].into_iter().collect();
    assert!(select_stage_purchase(
        &purchases,
        &[cat.plan_a_base.clone(), cat.plan_a_gmail_addon.clone()],
        &prev
    )
    .is_some());

    let bundle_after_strip = vec![PurchaseRecord {
        products: vec![cat.plan_a_base.clone(), cat.plan_a_ultra.clone()],
        purchase_token: "tok-bundle-2".into(),
        purchase_time: 200,
        purchase_state: 1,
        acknowledged: true,
        order_id: "GPA.2".into(),
    }];
    assert!(select_deferred_strip_purchase(&bundle_after_strip, "tok-bundle-2").is_some());

    let parsed_lib = library_row_to_purchase(
        r#"{"purchaseToken":"ptok","productIds":["g1.30gb"],"purchaseTime":123,"purchaseState":0}"#,
    )
    .unwrap();
    assert_eq!(parsed_lib.purchase_state, 1);
}

#[test]
fn sku_check_sanitizes_and_formats_micros() {
    let skus = validate_skus(&["g1.30gb".into(), "g1.30gb".into()]).unwrap();
    assert_eq!(skus, vec!["g1.30gb"]);
    assert!(validate_skus(&["bad.sku".into()]).is_err());

    let raw = vec![serde_json::json!({
        "sku": "g1.30gb",
        "offer_id": "",
        "base_plan_id": "monthly",
        "secretToken": "must-be-dropped",
        "phases": [{
            "price_amount_micros": "890000",
            "currency": "USD",
            "billing_period": "P1M",
            "billing_cycle_count": 0,
            "recurrence_mode": 1
        }]
    })];
    let returned: HashSet<String> = ["g1.30gb".to_string()].into_iter().collect();
    let res = sanitize_offers(&raw, &skus, &returned, &HashSet::new(), false).unwrap();
    assert_eq!(res.status, "observed");
    assert_eq!(res.items.len(), 1);
    assert!(!res.account_binding_verified);
    assert_eq!(format_micros("890000", "USD"), "0.89 USD");
    assert_eq!(format_micros("2000000", "USD"), "2.00 USD");
}

#[test]
fn adb_parsers_and_history_persistence_work() {
    let table = "List of devices attached\nemulator-5554\tdevice\n127.0.0.1:16384\toffline\n";
    let parsed = parse_adb_devices_table(table);
    assert_eq!(parsed.len(), 2);
    assert_eq!(
        prefer_alias(&["127.0.0.1:16384".into(), "emulator-5554".into()]),
        "emulator-5554"
    );

    let xml = r#"<hierarchy><node package="com.android.vending" content-desc="Signed in as alice@gmail.com" enabled="true" clickable="true" bounds="[10,20][50,60]"></node></hierarchy>"#;
    let nodes = parse_ui_nodes(xml);
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].x, 30);
    assert_eq!(nodes[0].y, 40);

    let tmp = tempfile::tempdir().unwrap();
    record_history(tmp.path(), "alice@gmail.com", 1, "listed").unwrap();
    let hist = read_history(tmp.path(), "alice@gmail.com");
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0].status, "listed");
    assert_eq!(latest_history(tmp.path()).len(), 1);

    let state_p = plan_a_state_path(tmp.path(), "alice@gmail.com");
    let rec = PurchaseRecord {
        products: vec!["g1.30gb".into()],
        purchase_token: "pt-1".into(),
        purchase_time: 1000,
        purchase_state: 1,
        acknowledged: true,
        order_id: "".into(),
    };
    let mut toks = HashMap::new();
    toks.insert("g1.30gb".to_string(), "off-1".to_string());
    let saved = record_purchase_in_state(&state_p, &rec, &toks, PlanAStage::Initial).unwrap();
    assert_eq!(saved.latest_token, "pt-1");
}

#[test]
fn frida_websocket_framing_and_handshake_roundtrip() {
    use crate::frida_client::{connect_frida_websocket_dbus, encode_ws_frame, read_ws_frame};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    // 1. Frame encode/decode roundtrip (including 16-bit extended length & masking)
    let payload = vec![0x42u8; 300];
    let frame = encode_ws_frame(0x2, &payload, Some([0xaa, 0xbb, 0xcc, 0xdd]));
    let mut cursor = std::io::Cursor::new(frame);
    let mut leftover = Vec::new();
    let (op, decoded) = read_ws_frame(&mut cursor, &mut leftover).unwrap().unwrap();
    assert_eq!(op, 0x2);
    assert_eq!(decoded, payload);

    // 2. Live /ws upgrade + binary D-Bus byte echo test
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let server_thread = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut req_buf = [0u8; 1024];
        let n = sock.read(&mut req_buf).unwrap();
        let req_text = String::from_utf8_lossy(&req_buf[..n]);
        assert!(req_text.starts_with("GET /ws HTTP/1.1\r\n"));
        assert!(req_text.contains("Upgrade: websocket"));
        sock.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        )
        .unwrap();
        sock.flush().unwrap();

        let mut rem = Vec::new();
        let (op, data) = read_ws_frame(&mut sock, &mut rem).unwrap().unwrap();
        assert_eq!(op, 0x2);
        assert_eq!(data, b"\x00AUTH ANONYMOUS\r\n");

        let reply = encode_ws_frame(0x2, b"OK 1234\r\n", None);
        sock.write_all(&reply).unwrap();
        sock.flush().unwrap();
    });

    let mut logs = Vec::new();
    let (mut stream, shutdown) = connect_frida_websocket_dbus(
        "127.0.0.1",
        port,
        Duration::from_secs(3),
        &mut |l| logs.push(l.to_string()),
    )
    .unwrap();
    assert!(logs.iter().any(|l| l.contains("101 Switching Protocols")));

    stream.write_all(b"\x00AUTH ANONYMOUS\r\n").unwrap();
    stream.flush().unwrap();
    let mut resp = [0u8; 32];
    let n = stream.read(&mut resp).unwrap();
    assert_eq!(&resp[..n], b"OK 1234\r\n");
    shutdown.store(true, Ordering::Relaxed);
    server_thread.join().unwrap();
}
