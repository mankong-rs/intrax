use super::*;
use crate::dns_provider::tests::{MockResponse, mock_http};
use std::path::PathBuf;
use std::sync::Arc;
const ZONE: &str = "example.com";
const HOST: &str = "web.apps.example.com";
const SECRET: &str = "private-test-value";
struct Temp(PathBuf);
impl Temp {
  fn new() -> Self {
    let path = std::env::temp_dir().join(format!("intrax-dns-{}", random_nonce()));
    std::fs::create_dir(&path).unwrap();
    Self(path)
  }
  fn journal(&self) -> Journal {
    Journal::new(&self.0)
  }
}
impl Drop for Temp {
  fn drop(&mut self) {
    let _ = std::fs::remove_dir_all(&self.0);
  }
}
fn client(policy: Policy, base: &str) -> Arc<BusinessDns> {
  let zone = Some(policy.zone.clone());
  let client = match policy.provider {
    Provider::Alidns => Client::Ali(AlidnsProvider {
      key_id: "id".into(),
      key_secret: SECRET.into(),
      base_url: base.into(),
      zone,
      timeout_secs: 10,
    }),
    Provider::Dnspod => Client::Pod(DnspodProvider {
      secret_id: "id".into(),
      secret_key: SECRET.into(),
      endpoint: base.into(),
      zone,
      timeout_secs: 10,
    }),
    Provider::Cloudflare { .. } => Client::Cloudflare(CloudflareProvider {
      token: SECRET.into(),
      base_url: base.into(),
      zone,
      timeout_secs: 10,
    }),
  };
  Arc::new(BusinessDns { policy, client })
}
fn ok(v: Value) -> MockResponse {
  (200, vec![], v.to_string())
}
fn ali_policy() -> Policy {
  Policy {
    provider: Provider::Alidns,
    zone: ZONE.into(),
    target: Target::A("192.0.2.1".parse().unwrap()),
    ttl: 600,
  }
}
fn ali_list(rows: Vec<Value>) -> Value {
  json!({"TotalCount":rows.len(),"DomainRecords":{"Record":rows}})
}
fn ali_row(p: &Policy) -> Value {
  let (kind, value) = p.target.parts();
  json!({"RR":"web.apps","DomainName":ZONE,"RecordId":"123","Type":kind,"Value":value,"TTL":600,"Status":"ENABLE","Locked":false,"Line":"default"})
}

/// 使用隔离测试区的真实凭据执行创建、精确回读和受控删除。
/// Cloudflare 还要求 `INTRAX_TEST_DNS_LIVE_ZONE_ID`；不设置测试环境时默认忽略。
#[tokio::test]
#[ignore = "requires isolated live DNS credentials and INTRAX_TEST_DNS_LIVE_{HOST,ZONE}"]
async fn live_business_record_lifecycle() {
  let kind = std::env::var("INTRAX_TEST_DNS_LIVE").expect("INTRAX_TEST_DNS_LIVE");
  let provider = match kind.as_str() {
    "alidns" => Provider::Alidns,
    "dnspod" => Provider::Dnspod,
    "cloudflare" => Provider::Cloudflare {
      zone_id: std::env::var("INTRAX_TEST_DNS_LIVE_ZONE_ID").expect("INTRAX_TEST_DNS_LIVE_ZONE_ID"),
    },
    _ => panic!("set INTRAX_TEST_DNS_LIVE=alidns|dnspod|cloudflare"),
  };
  let zone = std::env::var("INTRAX_TEST_DNS_LIVE_ZONE").expect("INTRAX_TEST_DNS_LIVE_ZONE");
  let host = std::env::var("INTRAX_TEST_DNS_LIVE_HOST").expect("INTRAX_TEST_DNS_LIVE_HOST");
  let target = std::env::var("INTRAX_TEST_DNS_LIVE_TARGET")
    .unwrap_or_else(|_| "192.0.2.1".into())
    .parse::<std::net::Ipv4Addr>()
    .expect("INTRAX_TEST_DNS_LIVE_TARGET must be an IPv4 address");
  let policy = Policy {
    provider,
    zone,
    target: Target::A(target),
    ttl: 600,
  };
  policy.validate().expect("valid live policy");
  let client = Arc::new(BusinessDns::from_env(policy).expect("provider credentials"));
  assert_eq!(
    client
      .inspect(&host)
      .await
      .expect("initial provider lookup"),
    Observation::Absent,
    "test host already exists; choose a fresh INTRAX_TEST_DNS_LIVE_HOST"
  );

  let dir = Temp::new();
  let journal = dir.journal();
  let created = journal
    .reconcile(client.clone(), "v018-live", 1, &host, Action::Ensure)
    .await;
  let observed = client.inspect(&host).await;
  let cleaned = journal
    .reconcile(client.clone(), "v018-live", 2, &host, Action::Cleanup)
    .await;
  let final_observation = client.inspect(&host).await;
  assert_eq!(created, Ok(Outcome::Verified));
  assert_eq!(observed, Ok(Observation::Matching));
  assert_eq!(cleaned, Ok(Outcome::Absent));
  assert_eq!(final_observation, Ok(Observation::Absent));
}

#[tokio::test]
async fn lifecycle_all_providers_and_types() {
  for provider in [
    Provider::Alidns,
    Provider::Cloudflare {
      zone_id: "zone1".into(),
    },
    Provider::Dnspod,
  ] {
    for target in [
      ali_policy().target,
      Target::Aaaa("2001:db8::1".parse().unwrap()),
      Target::Cname("ingress.example.net".into()),
    ] {
      let p = Policy {
        provider: provider.clone(),
        target,
        ..ali_policy()
      };
      let (kind, value) = p.target.parts();
      let (empty, created, matching, deleted) = match provider {
        Provider::Alidns => (
          ali_list(vec![]),
          json!({"RecordId":"123"}),
          ali_list(vec![ali_row(&p)]),
          json!({"RecordId":"123"}),
        ),
        Provider::Cloudflare { .. } => (
          json!({"success":true,"result_info":{"total_count":0},"result":[]}),
          json!({"success":true,"result":{"id":"123"}}),
          json!({"success":true,"result_info":{"total_count":1},"result":[{"id":"123","name":HOST,"type":kind,"content":value,"ttl":600,"proxied":false}]}),
          json!({"success":true,"result":{"id":"123"}}),
        ),
        Provider::Dnspod => (
          json!({"Response":{"Error":{"Code":"ResourceNotFound.NoDataOfRecord"}}}),
          json!({"Response":{"RecordId":123}}),
          json!({"Response":{"RecordCountInfo":{"TotalCount":1},"RecordList":[{"RecordId":123,"Name":"web.apps","Type":kind,"Value":value,"TTL":600,"LineId":"0","Status":"ENABLE","Locked":0}]}}),
          json!({"Response":{"RequestId":"confirmation"}}),
        ),
      };
      let mock = mock_http(vec![
        ok(empty.clone()),
        ok(created),
        ok(matching.clone()),
        ok(matching.clone()),
        ok(matching),
        ok(deleted),
        ok(empty),
      ])
      .await;
      let c = client(p, &mock.base);
      let dir = Temp::new();
      let j = dir.journal();
      let another = dir.journal();
      let (a, b) = tokio::join!(
        another.reconcile(c.clone(), "web", 1, HOST, Action::Ensure),
        j.reconcile(c.clone(), "web", 1, HOST, Action::Ensure)
      );
      assert_eq!(a, Ok(Outcome::Verified));
      assert_eq!(b, Ok(Outcome::Verified));
      let path = dir.0.join("service-dns.json");
      let persisted = std::fs::read_to_string(&path).unwrap();
      assert!(!persisted.contains(SECRET));
      assert!(persisted.contains("123"));
      #[cfg(unix)]
      {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
          std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
          0o600
        );
      }
      let j = dir.journal();
      assert_eq!(
        j.reconcile(c.clone(), "other", 2, HOST, Action::Cleanup)
          .await,
        Err(Error::Conflict)
      );
      assert_eq!(
        j.reconcile(c.clone(), "web", 2, HOST, Action::default())
          .await,
        Ok(Outcome::Retained)
      );
      assert_eq!(mock.requests.lock().unwrap().len(), 4);
      assert_eq!(
        j.reconcile(c.clone(), "web", 3, HOST, Action::Cleanup)
          .await,
        Ok(Outcome::Absent)
      );
      assert_eq!(
        j.reconcile(c.clone(), "web", 1, HOST, Action::Ensure).await,
        Err(Error::Stale)
      );
      assert_eq!(
        j.reconcile(c, "web", 3, HOST, Action::Cleanup).await,
        Ok(Outcome::Absent)
      );
      mock.task.await.unwrap();
      let requests = mock.requests.lock().unwrap();
      assert_eq!(requests.len(), 7);
      let add = &requests[1];
      let del = &requests[5];
      match provider {
        Provider::Alidns => {
          assert!(
            requests[0].target.contains("Action=DescribeDomainRecords")
              && requests[0].target.contains("RRKeyWord=web.apps")
          );
          for part in [
            "Action=AddDomainRecord",
            "RR=web.apps",
            "TTL=600",
            &format!("Type={kind}"),
            &format!("Value={}", percent_encode(&value)),
          ] {
            assert!(add.target.contains(part))
          }
          assert!(
            del.target.contains("Action=DeleteDomainRecord") && del.target.contains("RecordId=123")
          );
        }
        Provider::Cloudflare { .. } => {
          assert_eq!(add.method, "POST");
          assert_eq!(
            serde_json::from_str::<Value>(&add.body).unwrap(),
            json!({"name":HOST,"type":kind,"content":value,"ttl":600,"proxied":false})
          );
          assert_eq!(del.method, "DELETE");
          assert_eq!(del.target, "/zones/zone1/dns_records/123");
        }
        Provider::Dnspod => {
          assert_eq!(add.header("x-tc-action"), Some("CreateRecord"));
          assert_eq!(
            serde_json::from_str::<Value>(&add.body).unwrap(),
            json!({"Domain":ZONE,"SubDomain":"web.apps","RecordType":kind,"Value":value,"TTL":600,"RecordLine":"默认"})
          );
          assert_eq!(del.header("x-tc-action"), Some("DeleteRecord"));
          assert_eq!(
            serde_json::from_str::<Value>(&del.body).unwrap()["RecordId"],
            123
          );
        }
      }
    }
  }
}

#[tokio::test]
async fn lookup_must_prove_absence() {
  let row = ali_row(&ali_policy());
  for (response, error) in [
    (ok(ali_list(vec![row.clone()])), Error::Conflict),
    (
      ok(ali_list(vec![row.clone(), row.clone()])),
      Error::Conflict,
    ),
    (
      ok(json!({"TotalCount":1,"DomainRecords":{"Record":[]}})),
      Error::Incomplete,
    ),
    (
      ok(json!({"Code":"Forbidden","Message":SECRET})),
      Error::Rejected,
    ),
    (ok(json!({})), Error::Incomplete),
    (
      (
        429,
        vec![("Retry-After".into(), "42".into())],
        SECRET.into(),
      ),
      Error::RateLimited(Some(Duration::from_secs(42))),
    ),
    ((503, vec![], SECRET.into()), Error::Transport),
  ] {
    let mock = mock_http(vec![response, ok(json!({}))]).await;
    let dir = Temp::new();
    let c = client(ali_policy(), &mock.base);
    assert_eq!(
      dir
        .journal()
        .reconcile(c, "web", 1, HOST, Action::Ensure)
        .await,
      Err(error)
    );
    assert_eq!(mock.requests.lock().unwrap().len(), 1);
    mock.task.abort();
  }
}

#[tokio::test]
async fn lost_create_response_never_replayed_or_adopted() {
  let mock = mock_http(vec![
    ok(ali_list(vec![])),
    (500, vec![], SECRET.into()),
    ok(ali_list(vec![ali_row(&ali_policy())])),
  ])
  .await;
  let c = client(ali_policy(), &mock.base);
  let dir = Temp::new();
  for (generation, action) in [
    (1, Action::Ensure),
    (1, Action::Ensure),
    (2, Action::Cleanup),
  ] {
    assert_eq!(
      dir
        .journal()
        .reconcile(c.clone(), "web", generation, HOST, action)
        .await,
      Err(Error::Uncertain)
    );
  }
  assert_eq!(mock.requests.lock().unwrap().len(), 2);
  mock.task.abort();
}

#[tokio::test]
async fn cleanup_refuses_manual_changes_and_resumes_after_failure() {
  let row = ali_row(&ali_policy());
  let mut changed = row.clone();
  changed["TTL"] = json!(120);
  let mut replaced = row.clone();
  replaced["RecordId"] = json!("456");
  let mock = mock_http(vec![
    ok(ali_list(vec![])),
    ok(json!({"RecordId":"123"})),
    ok(ali_list(vec![row.clone()])),
    ok(ali_list(vec![row.clone()])),
    ok(ali_list(vec![changed])),
    ok(ali_list(vec![replaced])),
    ok(ali_list(vec![row])),
    (503, vec![], SECRET.into()),
    ok(ali_list(vec![])),
  ])
  .await;
  let c = client(ali_policy(), &mock.base);
  let dir = Temp::new();
  assert_eq!(
    dir
      .journal()
      .reconcile(c.clone(), "web", 1, HOST, Action::Ensure)
      .await,
    Ok(Outcome::Verified)
  );
  assert_eq!(
    dir
      .journal()
      .reconcile_guarded(c.clone(), "web", 2, HOST, Action::Cleanup, async { false })
      .await,
    Err(Error::Stale)
  );
  for result in [
    Err(Error::Conflict),
    Err(Error::Conflict),
    Err(Error::Transport),
    Ok(Outcome::Absent),
  ] {
    assert_eq!(
      dir
        .journal()
        .reconcile(c.clone(), "web", 2, HOST, Action::Cleanup)
        .await,
      result
    );
  }
  mock.task.await.unwrap();
  assert_eq!(
    mock
      .requests
      .lock()
      .unwrap()
      .iter()
      .filter(|r| r.target.contains("Action=DeleteDomainRecord"))
      .count(),
    1
  );
}

#[tokio::test]
async fn cleanup_cancels_on_recreated_service_and_needs_new_confirmation() {
  let row = ali_row(&ali_policy());
  let mock = mock_http(vec![
    ok(ali_list(vec![])),
    ok(json!({"RecordId":"123"})),
    ok(ali_list(vec![row.clone()])),
    ok(ali_list(vec![row.clone()])),
    (503, vec![], SECRET.into()),
    ok(ali_list(vec![row.clone()])),
    ok(ali_list(vec![row.clone()])),
    ok(json!({"RecordId":"123"})),
    ok(ali_list(vec![])),
  ])
  .await;
  let client = client(ali_policy(), &mock.base);
  let dir = Temp::new();
  let journal = dir.journal();
  assert_eq!(
    journal
      .reconcile(client.clone(), "web", 1, HOST, Action::Ensure)
      .await,
    Ok(Outcome::Verified)
  );
  assert_eq!(
    journal
      .reconcile_guarded(client.clone(), "web", 2, HOST, Action::Cleanup, async {
        true
      })
      .await,
    Err(Error::Transport)
  );
  let saved = journal.records().await.unwrap();
  assert_eq!(saved.len(), 1);
  assert!(saved[0].deleting);
  assert_eq!(saved[0].generation, 2);
  journal.defer_cleanup(HOST, 2, "123", 15).await.unwrap();
  let saved = journal.records().await.unwrap();
  assert_eq!(saved[0].failures, 1);
  assert!(saved[0].retry_at > 0);

  // A recreated service invalidates the durable intent and returns ownership
  // to a retained state. No delete request is sent for this attempt.
  assert_eq!(
    journal
      .reconcile_guarded(client.clone(), "web", 2, HOST, Action::Cleanup, async {
        false
      })
      .await,
    Err(Error::Stale)
  );
  let saved = journal.records().await.unwrap();
  assert!(!saved[0].deleting);
  assert_eq!(saved[0].failures, 0);
  assert_eq!(saved[0].retry_at, 0);

  // A fresh administrator confirmation at the same catalog revision can
  // explicitly resume cleanup of the retained record.
  assert_eq!(
    journal
      .reconcile_guarded(client, "web", 2, HOST, Action::Cleanup, async { true })
      .await,
    Ok(Outcome::Absent)
  );
  assert!(journal.records().await.unwrap().is_empty());
  mock.task.await.unwrap();
  assert_eq!(mock.requests.lock().unwrap().len(), 9);
}

#[tokio::test]
async fn cleanup_releases_ownership_when_the_record_is_already_absent() {
  let row = ali_row(&ali_policy());
  let mock = mock_http(vec![
    ok(ali_list(vec![])),
    ok(json!({"RecordId":"123"})),
    ok(ali_list(vec![row])),
    ok(ali_list(vec![])),
  ])
  .await;
  let client = client(ali_policy(), &mock.base);
  let dir = Temp::new();
  let journal = dir.journal();
  assert_eq!(
    journal
      .reconcile(client.clone(), "web", 1, HOST, Action::Ensure)
      .await,
    Ok(Outcome::Verified)
  );
  assert_eq!(
    journal
      .reconcile(client, "web", 2, HOST, Action::Cleanup)
      .await,
    Ok(Outcome::Absent)
  );
  assert!(journal.records().await.unwrap().is_empty());
  mock.task.await.unwrap();
  assert!(
    !mock
      .requests
      .lock()
      .unwrap()
      .iter()
      .any(|r| r.target.contains("Action=DeleteDomainRecord"))
  );
}

#[tokio::test]
async fn server_confirmation_deletes_only_the_retained_owned_record() {
  use crate::server::{DnsCleanupRequest, Server};
  use crate::services::ServiceCatalog;
  use intrax_core::config::ServerConfig;
  use intrax_core::publication::{
    ExternalPublicationZone, ManagedRecord, ServicePublicationConfig,
  };
  let policy = ali_policy();
  let publication = ServicePublicationConfig {
    enabled: true,
    external_zones: vec![ExternalPublicationZone {
      domain: "apps.example.com".into(),
      addresses: vec!["192.0.2.1".parse().unwrap()],
      include_apex: false,
      https_port: 443,
      ca_cert_path: None,
    }],
    managed_records: vec![ManagedRecord {
      service_id: "web".into(),
      client_id: "connector".into(),
      host: HOST.into(),
      ingress_zone: "apps.example.com".into(),
      policy: policy.clone(),
      apply: true,
      certificate: Default::default(),
      allow_cleanup: true,
      preprovision: false,
    }],
    ..Default::default()
  };
  publication.validate().unwrap();
  let dir = Temp::new();
  let catalog =
    Arc::new(ServiceCatalog::open(dir.0.join("services.json"), dir.0.join("certs")).unwrap());
  catalog.publication.configure(publication.clone()).unwrap();
  let service = serde_json::from_value(json!({
    "id": "web",
    "name": "web",
    "client_id": "connector",
    "tunnel_type": "http",
    "local_host": "127.0.0.1",
    "local_port": 8080,
    "domain": HOST,
    "publication": {"mode": "managed", "zone": "apps.example.com"}
  }))
  .unwrap();
  let (_, entry_generation) = catalog.create(service, &Default::default()).unwrap();
  let row = ali_row(&policy);
  let mock = mock_http(vec![
    ok(ali_list(vec![])),
    ok(json!({"RecordId":"123"})),
    ok(ali_list(vec![row.clone()])),
    ok(ali_list(vec![row])),
    ok(json!({"RecordId":"123"})),
    ok(ali_list(vec![])),
  ])
  .await;
  let provider = client(policy, &mock.base);
  let journal = dir.journal();
  assert_eq!(
    journal
      .reconcile(
        provider.clone(),
        "web",
        entry_generation,
        HOST,
        Action::Ensure
      )
      .await,
    Ok(Outcome::Verified)
  );
  let (_, catalog_revision) = catalog.delete("web").unwrap();
  let core = Server::new(ServerConfig {
    token: "test".into(),
    service_publication: publication,
    ..Default::default()
  })
  .with_services(catalog)
  .core_handle();
  let result = core
    .confirm_dns_cleanup_for_test(
      DnsCleanupRequest {
        host: HOST.into(),
        service_id: "web".into(),
        client_id: "connector".into(),
        record_id: "123".into(),
        entry_generation,
        catalog_revision,
      },
      provider,
    )
    .await
    .unwrap();
  assert_eq!(result.state, "removed");
  assert_eq!(result.reason, None);
  assert!(journal.records().await.unwrap().is_empty());
  mock.task.await.unwrap();
  assert_eq!(mock.requests.lock().unwrap().len(), 6);
}

#[tokio::test]
async fn disabled_automation_lists_retained_dns_ownership_without_writes() {
  use crate::server::Server;
  use crate::services::ServiceCatalog;
  use intrax_core::config::ServerConfig;
  use intrax_core::publication::{
    ExternalPublicationZone, ManagedRecord, ServicePublicationConfig,
  };
  let policy = ali_policy();
  let publication = ServicePublicationConfig {
    enabled: false,
    external_zones: vec![ExternalPublicationZone {
      domain: "apps.example.com".into(),
      addresses: vec!["192.0.2.1".parse().unwrap()],
      include_apex: false,
      https_port: 443,
      ca_cert_path: None,
    }],
    managed_records: vec![ManagedRecord {
      service_id: "web".into(),
      client_id: "connector".into(),
      host: HOST.into(),
      ingress_zone: "apps.example.com".into(),
      policy: policy.clone(),
      apply: true,
      certificate: Default::default(),
      allow_cleanup: true,
      preprovision: false,
    }],
    ..Default::default()
  };
  publication.validate().unwrap();
  let dir = Temp::new();
  let catalog =
    Arc::new(ServiceCatalog::open(dir.0.join("services.json"), dir.0.join("certs")).unwrap());
  catalog.publication.configure(publication.clone()).unwrap();
  let service = serde_json::from_value(json!({
    "id": "web",
    "client_id": "connector",
    "tunnel_type": "http",
    "local_host": "127.0.0.1",
    "local_port": 8080,
    "domain": HOST
  }))
  .unwrap();
  let (_, generation) = catalog.create(service, &Default::default()).unwrap();
  let row = ali_row(&policy);
  let mock = mock_http(vec![
    ok(ali_list(vec![])),
    ok(json!({"RecordId":"123"})),
    ok(ali_list(vec![row])),
  ])
  .await;
  let provider = client(policy, &mock.base);
  let journal = dir.journal();
  assert_eq!(
    journal
      .reconcile(provider, "web", generation, HOST, Action::Ensure)
      .await,
    Ok(Outcome::Verified)
  );
  let core = Server::new(ServerConfig {
    token: "test".into(),
    service_publication: publication,
    ..Default::default()
  })
  .with_services(catalog.clone())
  .core_handle();
  let active = core.dns_cleanup_list().await.unwrap();
  assert!(!active.enabled);
  assert!(active.candidates.is_empty());
  assert_eq!(active.inventory.len(), 1);
  assert_eq!(active.inventory[0].state, "active");
  assert_eq!(active.inventory[0].client_id.as_deref(), Some("connector"));
  catalog.delete("web").unwrap();
  let retained = core.dns_cleanup_list().await.unwrap();
  assert_eq!(retained.inventory.len(), 1);
  assert_eq!(retained.inventory[0].state, "detached");
  assert!(retained.candidates.is_empty());
  assert!(retained.pending.is_empty());
  assert_eq!(journal.records().await.unwrap().len(), 1);
  mock.task.await.unwrap();
  assert_eq!(mock.requests.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn explicit_adoption_records_exact_provider_id_without_mutation() {
  let row = ali_row(&ali_policy());
  let mock = mock_http(vec![
    ok(ali_list(vec![row.clone()])),
    ok(ali_list(vec![row.clone()])),
    ok(ali_list(vec![row])),
  ])
  .await;
  let provider = client(ali_policy(), &mock.base);
  let dir = Temp::new();
  let journal = dir.journal();
  assert_eq!(
    journal.preview_adoption(&provider, HOST).await,
    Ok("123".into())
  );
  assert_eq!(
    journal
      .adopt_guarded(provider.clone(), "web", 2, HOST, "456", async {
        panic!("mismatched record must not be saved")
      })
      .await,
    Err(Error::Conflict)
  );
  assert!(journal.records().await.unwrap().is_empty());
  assert_eq!(
    journal
      .adopt_guarded(provider.clone(), "web", 2, HOST, "123", async { true })
      .await,
    Ok(Outcome::Verified)
  );
  let saved = journal.records().await.unwrap();
  assert_eq!(saved.len(), 1);
  assert_eq!(saved[0].service_id, "web");
  assert_eq!(saved[0].record_id.as_deref(), Some("123"));
  assert_eq!(saved[0].generation, 2);
  assert!(!saved[0].deleting);
  assert_eq!(
    journal
      .adopt_guarded(provider, "web", 3, HOST, "123", async {
        panic!("idempotent adoption must not repeat provider lookup")
      })
      .await,
    Ok(Outcome::Verified)
  );
  mock.task.await.unwrap();
  let requests = mock.requests.lock().unwrap();
  assert_eq!(requests.len(), 3);
  assert!(
    requests
      .iter()
      .all(|request| request.target.contains("Action=DescribeDomainRecords"))
  );
}

#[tokio::test]
async fn core_previews_and_confirms_existing_record_adoption() {
  use crate::server::{DnsAdoptionRequest, Server};
  use crate::services::ServiceCatalog;
  use intrax_core::config::ServerConfig;
  use intrax_core::publication::{
    ExternalPublicationZone, ManagedRecord, ServicePublicationConfig,
  };
  let policy = ali_policy();
  let publication = ServicePublicationConfig {
    enabled: true,
    external_zones: vec![ExternalPublicationZone {
      domain: "apps.example.com".into(),
      addresses: vec!["192.0.2.1".parse().unwrap()],
      include_apex: false,
      https_port: 443,
      ca_cert_path: None,
    }],
    managed_records: vec![ManagedRecord {
      service_id: "web".into(),
      client_id: "connector".into(),
      host: HOST.into(),
      ingress_zone: "apps.example.com".into(),
      policy: policy.clone(),
      apply: true,
      certificate: Default::default(),
      allow_cleanup: true,
      preprovision: false,
    }],
    ..Default::default()
  };
  publication.validate().unwrap();
  let dir = Temp::new();
  let catalog =
    Arc::new(ServiceCatalog::open(dir.0.join("services.json"), dir.0.join("certs")).unwrap());
  catalog.publication.configure(publication.clone()).unwrap();
  let service = serde_json::from_value(json!({
    "id": "web",
    "client_id": "connector",
    "tunnel_type": "http",
    "local_host": "127.0.0.1",
    "local_port": 8080,
    "domain": HOST,
    "publication": {"mode": "managed", "zone": "apps.example.com"}
  }))
  .unwrap();
  let (_, revision) = catalog.create(service, &Default::default()).unwrap();
  let row = ali_row(&policy);
  let mock = mock_http(vec![
    ok(ali_list(vec![row.clone()])),
    ok(ali_list(vec![row])),
  ])
  .await;
  let provider = client(policy, &mock.base);
  let core = Server::new(ServerConfig {
    token: "test".into(),
    service_publication: publication,
    ..Default::default()
  })
  .with_services(catalog.clone())
  .core_handle();
  let preview = core
    .dns_adoption_preview_for_test("web", provider.clone())
    .await
    .unwrap();
  assert_eq!(preview.record_id, "123");
  assert_eq!(preview.host, HOST);
  assert_eq!(preview.provider, "alidns");
  assert_eq!(preview.catalog_revision, revision);
  let adopted = core
    .confirm_dns_adoption_for_test(
      "web",
      DnsAdoptionRequest {
        record_id: "123".into(),
        catalog_revision: revision,
      },
      provider,
    )
    .await
    .unwrap();
  assert_eq!(adopted.state, "adopted");
  assert_eq!(adopted.record_id, "123");
  let saved = dir.journal().records().await.unwrap();
  assert_eq!(saved.len(), 1);
  assert_eq!(saved[0].record_id.as_deref(), Some("123"));
  catalog.delete("web").unwrap();
  let inventory = core.dns_cleanup_list().await.unwrap();
  assert_eq!(inventory.candidates.len(), 1);
  assert_eq!(inventory.candidates[0].record_id, "123");
  mock.task.await.unwrap();
  let requests = mock.requests.lock().unwrap();
  assert_eq!(requests.len(), 2);
  assert!(
    requests
      .iter()
      .all(|request| request.target.contains("Action=DescribeDomainRecords"))
  );
}

#[tokio::test]
async fn rejects_invalid_policy_host_and_corrupt_storage_before_network() {
  let dir = Temp::new();
  let c = client(ali_policy(), "http://127.0.0.1:1");
  for host in [
    ZONE,
    "badexample.com",
    "a.example.com.foreign",
    "*.example.com",
    "name.example.com/",
  ] {
    assert_eq!(
      dir
        .journal()
        .reconcile(c.clone(), "web", 1, host, Action::Ensure)
        .await,
      Err(Error::Invalid)
    );
  }
  let path = dir.0.join("service-dns.json");
  assert!(!path.exists());
  for p in [
    Policy {
      target: Target::Cname(HOST.into()),
      ..ali_policy()
    },
    Policy {
      ttl: 0,
      ..ali_policy()
    },
    Policy {
      provider: Provider::Cloudflare {
        zone_id: "../zone".into(),
      },
      ..ali_policy()
    },
  ] {
    assert_eq!(
      dir
        .journal()
        .reconcile(
          client(p, "http://127.0.0.1:1"),
          "web",
          1,
          HOST,
          Action::Ensure
        )
        .await,
      Err(Error::Invalid)
    );
  }
  std::fs::write(&path, "{}").unwrap();
  assert_eq!(
    dir
      .journal()
      .reconcile(c, "web", 1, HOST, Action::Ensure)
      .await,
    Err(Error::Storage)
  );
  assert_eq!(std::fs::read_to_string(path).unwrap(), "{}");
}

#[tokio::test]
async fn dry_run_only_queries_and_never_assumes_ownership() {
  let p = ali_policy();
  let mut foreign = ali_row(&p);
  foreign["Type"] = json!("CNAME");
  let mock = mock_http(vec![
    ok(ali_list(vec![])),
    ok(ali_list(vec![ali_row(&p)])),
    ok(ali_list(vec![foreign])),
  ])
  .await;
  let c = client(p, &mock.base);
  for result in [
    Observation::Absent,
    Observation::Matching,
    Observation::Conflict,
  ] {
    assert_eq!(c.inspect(HOST).await, Ok(result));
  }
  mock.task.await.unwrap();
  assert!(
    mock
      .requests
      .lock()
      .unwrap()
      .iter()
      .all(|r| r.target.contains("Action=DescribeDomainRecords"))
  );
}

#[test]
fn plan_is_limited_to_eligible_routes_and_hides_zone_id() {
  let mut service:crate::services::ManagedService=serde_json::from_value(json!({
   "id":"web","client_id":"office","domain":"WEB.apps.example.com/v1","tunnel_type":"http","local_host":"127.0.0.1","local_port":8080
 })).unwrap();
  let p = Policy {
    provider: Provider::Cloudflare {
      zone_id: "zone-private".into(),
    },
    ..ali_policy()
  };
  let plan = super::plan(&p, &service).unwrap();
  assert_eq!(plan.host, HOST);
  assert_eq!(plan.relative_name, "web.apps");
  assert_eq!(plan.observation, Observation::Unchecked);
  assert!(
    !serde_json::to_string(&plan)
      .unwrap()
      .contains("zone-private")
  );
  service.publication =
    Some(crate::service_publication::ServicePublication::External { zone: ZONE.into() });
  assert!(super::plan(&p, &service).is_err());
  service.publication = None;
  service.tunnel_type = "https".into();
  assert!(super::plan(&p, &service).is_err());
  service.tls_terminate = true;
  assert!(super::plan(&p, &service).is_ok());
  service.domain = Some("*.example.com".into());
  assert!(super::plan(&p, &service).is_err());
}

#[tokio::test]
async fn delayed_visibility_never_causes_duplicate_create() {
  let p = ali_policy();
  let mock = mock_http(vec![
    ok(ali_list(vec![])),
    ok(json!({"RecordId":"123"})),
    ok(ali_list(vec![])),
    ok(ali_list(vec![ali_row(&p)])),
  ])
  .await;
  let c = client(p, &mock.base);
  let dir = Temp::new();
  for outcome in [Outcome::Pending, Outcome::Verified] {
    assert_eq!(
      dir
        .journal()
        .reconcile(c.clone(), "web", 1, HOST, Action::Ensure)
        .await,
      Ok(outcome)
    );
  }
  mock.task.await.unwrap();
  assert_eq!(
    mock
      .requests
      .lock()
      .unwrap()
      .iter()
      .filter(|r| r.target.contains("Action=AddDomainRecord"))
      .count(),
    1
  );
}

#[tokio::test]
async fn managed_publication_orders_tls_provider_and_resolver_checks() {
  use crate::service_publication::ManagedCheck;
  use intrax_core::publication::{ExternalPublicationZone, ManagedRecord};
  use std::sync::atomic::{AtomicU16, Ordering};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  let dir = Temp::new();
  let key = rcgen::KeyPair::generate().unwrap();
  let cert = rcgen::CertificateParams::new(vec![HOST.to_owned()])
    .unwrap()
    .self_signed(&key)
    .unwrap();
  let ca = dir.0.join("ca.crt");
  std::fs::write(&ca, cert.pem()).unwrap();
  let tls = rustls::ServerConfig::builder_with_provider(intrax_io::cert::crypto_provider())
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
      vec![cert.der().clone()],
      rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    )
    .unwrap();
  let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
  let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let status = Arc::new(AtomicU16::new(503));
  let response = status.clone();
  let gateway = tokio::spawn(async move {
    while let Ok((tcp, _)) = listener.accept().await {
      let Ok(mut io) = acceptor.accept(tcp).await else {
        continue;
      };
      let mut buf = [0; 512];
      let mut n = 0;
      while !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
        let Ok(len) = io.read(&mut buf[n..]).await else {
          break;
        };
        if len == 0 {
          break;
        }
        n += len;
      }
      if n == 0 {
        continue;
      }
      assert!(buf.starts_with(b"HEAD /docs HTTP/1.1\r\nHost: web.apps.example.com:"));
      let code = response.load(Ordering::SeqCst);
      io.write_all(
        format!("HTTP/1.1 {code} Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
          .as_bytes(),
      )
      .await
      .unwrap();
      let _ = io.shutdown().await;
    }
  });
  let zone = ExternalPublicationZone {
    domain: "apps.example.com".into(),
    addresses: vec![addr.ip()],
    include_apex: false,
    https_port: addr.port(),
    ca_cert_path: Some(ca.to_string_lossy().into_owned()),
  };
  let p = Policy {
    target: Target::Cname("edge.example.net".into()),
    ..ali_policy()
  };
  let grant = ManagedRecord {
    service_id: "web".into(),
    client_id: "connector".into(),
    host: HOST.into(),
    ingress_zone: zone.domain.clone(),
    policy: p.clone(),
    apply: true,
    certificate: Default::default(),
    allow_cleanup: false,
    preprovision: false,
  };
  let mock = mock_http(vec![
    ok(ali_list(vec![])), // preview
    ok(ali_list(vec![])), // owner changed while lookup was running
    ok(ali_list(vec![])),
    ok(json!({"RecordId":"123"})),
    ok(ali_list(vec![ali_row(&p)])),
    ok(ali_list(vec![ali_row(&p)])),
  ])
  .await;
  let make_client = || Ok(Arc::try_unwrap(client(p.clone(), &mock.base)).ok().unwrap());
  let journal = dir.journal();
  let check = ManagedCheck {
    certificate_path: ca.to_str().unwrap(),
    grant: &grant,
    zone: &zone,
    path: "/docs",
    timeout: Duration::from_secs(5),
    journal: &journal,
    revision: 1,
  };
  let lookup = |_: String, _| async { Ok(vec![addr]) };
  let bad = check.run(make_client(), async { true }, lookup).await;
  assert_eq!(bad.reason.as_deref(), Some("http_status"));
  status.store(200, Ordering::SeqCst);
  let wrong = ManagedRecord {
    host: "wrong.apps.example.com".into(),
    ..grant.clone()
  };
  let bad = ManagedCheck {
    grant: &wrong,
    ..check
  }
  .run(make_client(), async { true }, lookup)
  .await;
  assert_eq!(bad.reason.as_deref(), Some("tls_verify"));
  let mismatch = check
    .run(make_client(), async { true }, |_, _| async {
      Ok(vec!["192.0.2.9:443".parse().unwrap()])
    })
    .await;
  assert_eq!(mismatch.reason.as_deref(), Some("dns_mismatch"));
  assert!(mock.requests.lock().unwrap().is_empty());
  let native = ManagedRecord {
    certificate: intrax_core::publication::CertificateMode::Acme,
    ..grant.clone()
  };
  let waiting = ManagedCheck {
    grant: &native,
    certificate_path: "",
    ..check
  }
  .run(make_client(), async { panic!("unexpected write") }, lookup)
  .await;
  assert_eq!(waiting.reason.as_deref(), Some("acme_loading"));
  assert!(mock.requests.lock().unwrap().is_empty());
  let preview = ManagedRecord {
    apply: false,
    ..grant.clone()
  };
  let dry = ManagedCheck {
    grant: &preview,
    ..check
  }
  .run(
    make_client(),
    async { panic!("preview attempted to write") },
    lookup,
  )
  .await;
  assert_eq!(dry.reason.as_deref(), Some("provider_preview"));
  assert!(!dir.0.join("service-dns.json").exists());
  let stale = check.run(make_client(), async { false }, lookup).await;
  assert_eq!(stale.reason.as_deref(), Some("configuration_pending"));
  assert_eq!(mock.requests.lock().unwrap().len(), 2);
  let pending = check
    .run(make_client(), async { true }, |name, _| async move {
      if name == HOST {
        Err("dns_lookup")
      } else {
        Ok(vec![addr])
      }
    })
    .await;
  assert_eq!(pending.reason.as_deref(), Some("provider_pending"));
  let ready = check.run(make_client(), async { true }, lookup).await;
  assert_eq!(ready.state, "ready");
  assert_eq!(ready.http_status, Some(200));
  assert_eq!(ready.tls_state, "valid");
  assert_eq!(
    mock
      .requests
      .lock()
      .unwrap()
      .iter()
      .filter(|r| r.target.contains("Action=AddDomainRecord"))
      .count(),
    1
  );
  gateway.abort();
  mock.task.await.unwrap();
}
