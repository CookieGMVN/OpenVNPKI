//! One look at the real default timestamp authority. Sends a SHA-256 of 32
//! random bytes and nothing else. Never runs unless asked:
//! `OVNP_REAL_TSA=1 cargo test -p ovnp-gateway --test real_tsa -- --ignored --nocapture`
//! (set `OVNP_REAL_TSA_OUT` to an absolute directory to keep the answer as
//! `tsa-ca-gov-vn.tsr` and the request as `tsa-ca-gov-vn.req`).

use std::sync::{Arc, RwLock};

use ovnp_cms::{TsRequest, check_ts_response, ts_request};
use ovnp_gateway::{HttpTimestamper, Timestamper, TsaCall};
use time::OffsetDateTime;

fn save(dir: &str, req: &TsRequest, resp: &[u8]) {
    std::fs::write(format!("{dir}/tsa-ca-gov-vn.tsr"), resp).unwrap();
    std::fs::write(format!("{dir}/tsa-ca-gov-vn.req"), &req.der).unwrap();
}

#[tokio::test]
#[ignore = "talks to the real timestamp authority; set OVNP_REAL_TSA=1"]
async fn real_tsa_answers() {
    if std::env::var("OVNP_REAL_TSA").as_deref() != Ok("1") {
        eprintln!("skipped: OVNP_REAL_TSA is not 1");
        return;
    }
    let mut random = [0u8; 32];
    getrandom::fill(&mut random).unwrap();
    let req = ts_request(&random);
    let tsa = HttpTimestamper::new(Arc::new(RwLock::new(None)));

    // Production path: the default, then its own fallback.
    let mut attempts: Vec<(String, Option<String>)> = vec![("production default".into(), None)];
    let mut winner = None;
    let first = tsa
        .stamp(TsaCall {
            request_der: req.der.clone(),
            url: None,
        })
        .await;
    match first {
        Ok(s) => winner = Some((attempts.remove(0).0, s)),
        Err(e) => {
            eprintln!("production default (http, with its fallback) failed: {e:?}");
            attempts.clear();
            for url in ["https://tsa.ca.gov.vn", "https://ca.gov.vn/tsa"] {
                match tsa
                    .stamp(TsaCall {
                        request_der: req.der.clone(),
                        url: Some(url.into()),
                    })
                    .await
                {
                    Ok(s) => {
                        winner = Some((url.to_string(), s));
                        break;
                    }
                    Err(e) => eprintln!("{url} failed: {e:?}"),
                }
            }
        }
    }
    let (how, stamped) = winner.expect("no timestamp authority answered");
    let ts = check_ts_response(&stamped.der, &req, OffsetDateTime::now_utc())
        .expect("the answer passes check_ts_response");
    println!("how: {how}");
    println!("answering host: {}", stamped.host);
    println!("fallback used: {}", stamped.host != "tsa.ca.gov.vn");
    println!("genTime: {}", ts.gen_time);
    println!("TSA subject: {}", ts.tsa_subject);
    println!("response bytes: {}", stamped.der.len());
    if let Ok(dir) = std::env::var("OVNP_REAL_TSA_OUT") {
        save(&dir, &req, &stamped.der);
    }
}
