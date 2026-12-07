//! Writes signed PDFs made with SoftHSM, for `scripts/verify-pdf.sh`.
//! All input is generated or made up; the timestamp is the fake authority's.
//! One line: `source <(scripts/softhsm-fixture.sh) && OVNP_PDF_SAMPLES=/abs/dir cargo test -p ovnp-gateway --test pdf_samples -- --ignored`

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ovnp_cms::test_tsa::FakeTsa;
use ovnp_gateway::{
    ApprovalDecision, GatewayEvent, GatewayState, SessionPolicy, Stamped, SystemClock, Timestamper,
    TsaCall, TsaError, serve,
};
use ovnp_pdfsign::testpdf;
use ovnp_pkcs11::{ModuleInfo, ModuleSource, spawn_worker};
use ovnp_store::{RememberPin, RequestLog, SiteKind, Sites};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

const ORIGIN: &str = "http://localhost:8000";

struct FakeTimestamper(FakeTsa);

impl Timestamper for FakeTimestamper {
    fn stamp(
        &self,
        req: TsaCall,
    ) -> Pin<Box<dyn Future<Output = Result<Stamped, TsaError>> + Send>> {
        let der = self
            .0
            .respond(&req.request_der, ovnp_cms::test_tsa::Tweak::None);
        Box::pin(async move {
            Ok(Stamped {
                der,
                host: "fake-tsa.example".into(),
            })
        })
    }

    fn target(&self, _url: Option<&str>) -> (String, bool) {
        ("fake-tsa.example".into(), false)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs SoftHSM and OVNP_PDF_SAMPLES"]
async fn write_samples() {
    let (Ok(module), Ok(out)) = (
        std::env::var("SOFTHSM2_MODULE"),
        std::env::var("OVNP_PDF_SAMPLES"),
    ) else {
        panic!("set SOFTHSM2_MODULE (scripts/softhsm-fixture.sh) and OVNP_PDF_SAMPLES");
    };
    let out = PathBuf::from(out);
    assert!(out.is_absolute());
    std::fs::create_dir_all(&out).unwrap();

    let worker = spawn_worker(
        vec![ModuleInfo {
            path: PathBuf::from(module),
            source: ModuleSource::Custom,
        }],
        Duration::from_millis(200),
    );
    while worker.tokens().iter().map(|t| t.certs.len()).sum::<usize>() < 2 {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let dir = tempfile::tempdir().unwrap();
    let mut sites = Sites::default();
    sites.allow(ORIGIN, SiteKind::Website).unwrap();
    let (tx, mut rx) = mpsc::channel(16);
    let state = GatewayState {
        timestamper: Arc::new(FakeTimestamper(FakeTsa::new())),
        local_offset: time::UtcOffset::from_hms(7, 0, 0).unwrap(),
        backend: Arc::new(worker),
        sites: Arc::new(RwLock::new(sites)),
        ask_unknown: Arc::new(AtomicBool::new(true)),
        remember_mode: Arc::new(RwLock::new(RememberPin::Never)),
        policy: Arc::new(Mutex::new(SessionPolicy::new(Arc::new(SystemClock)))),
        events: tx,
        log: Arc::new(Mutex::new(
            RequestLog::open(&dir.path().join("requests.jsonl")).unwrap(),
        )),
    };
    let (addr, _server) = serve(state, 0).await.unwrap();
    tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            if let GatewayEvent::Approval(a) = ev {
                let _ = a.reply.send(ApprovalDecision::Approve {
                    pin: Zeroizing::new("123456".into()),
                    remember: false,
                    silent_10min: false,
                });
            }
        }
    });

    let http = reqwest::Client::new();
    let base = format!("http://{addr}");
    let certs: Vec<Value> = http
        .get(format!("{base}/v1/certificates"))
        .header("Origin", ORIGIN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rsa = certs
        .iter()
        .find(|c| c["key"].as_str().unwrap().starts_with("RSA"))
        .unwrap()["id"]
        .clone();

    let sign = |pdf: Vec<u8>, appearance: Option<Value>, timestamp: bool| {
        let http = http.clone();
        let base = base.clone();
        let rsa = rsa.clone();
        async move {
            let mut body = json!({ "certId": rsa, "pdf": B64.encode(pdf), "timestamp": timestamp });
            if let Some(a) = appearance {
                body["appearance"] = a;
            }
            let res = http
                .post(format!("{base}/v1/sign/pdf"))
                .header("Origin", ORIGIN)
                .json(&body)
                .send()
                .await
                .unwrap();
            let status = res.status();
            let v: Value = res.json().await.unwrap();
            assert_eq!(status, 200, "{v}");
            B64.decode(v["pdf"].as_str().unwrap()).unwrap()
        }
    };
    let corner = json!({ "page": 1, "x": 30, "y": 30, "width": 220, "height": 70 });
    let write = |name: &str, bytes: &[u8]| std::fs::write(out.join(name), bytes).unwrap();

    write(
        "invisible-no-tsa.pdf",
        &sign(testpdf::simple(1), None, false).await,
    );
    // Rotated a quarter turn, box at the top-left as viewed.
    write(
        "rotated-visible-tsa.pdf",
        &sign(
            testpdf::rotated(90, [0.0, 0.0, 612.0, 792.0]),
            Some(corner.clone()),
            true,
        )
        .await,
    );
    let first = sign(testpdf::simple(2), None, true).await;
    write(
        "twice.pdf",
        &sign(
            first,
            Some(json!({ "page": 2, "x": 300, "y": 600, "width": 220, "height": 70 })),
            false,
        )
        .await,
    );
    let quartz = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../pdfsign/tests/fixtures/quartz.pdf"
    ))
    .unwrap();
    write("quartz-tsa.pdf", &sign(quartz, Some(corner), true).await);
}
