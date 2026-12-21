use super::*;

// Send each operation once. A lost create response may already have changed DNS.
// Never propagate URLs, credentials, arbitrary provider messages or response bodies.
async fn send(
  method: &str,
  url: &str,
  headers: &[(String, String)],
  body: Option<&str>,
) -> Result<Value, Error> {
  let resp = request(
    method,
    url,
    headers,
    body.map(str::as_bytes),
    Duration::from_secs(10),
    MAX_BODY,
  )
  .await
  .map_err(|_| Error::Transport)?;
  match resp.status {
    429 => return Err(Error::RateLimited(retry_after(&resp))),
    408 | 500..=599 => return Err(Error::Transport),
    200..=299 => {}
    _ => return Err(Error::Rejected),
  }
  serde_json::from_slice(&resp.body).map_err(|_| Error::Incomplete)
}

async fn ali(client: &AlidnsProvider, params: &[(&str, String)]) -> Result<Value, Error> {
  let url = client.signed_url(params, &random_nonce(), now_unix());
  let v = send("GET", &url, &[], None).await?;
  if let Some(code) = v.get("Code") {
    return Err(
      if code.as_str().is_some_and(|s| s.starts_with("Throttling")) {
        Error::RateLimited(None)
      } else {
        Error::Rejected
      },
    );
  }
  Ok(v)
}

async fn pod(client: &DnspodProvider, action: &str, payload: Value) -> Result<Value, Error> {
  let body = payload.to_string();
  let headers = client.authorization(action, &body, now_unix());
  let mut data = send("POST", &client.endpoint, &headers, Some(&body)).await?;
  let response = data
    .get_mut("Response")
    .filter(|v| v.is_object())
    .ok_or(Error::Incomplete)?
    .take();
  if let Some(error) = response.get("Error") {
    return Err(match error["Code"].as_str() {
      Some("RequestLimitExceeded") => Error::RateLimited(None),
      Some("ResourceNotFound.NoDataOfRecord") if action == "DescribeRecordList" => {
        return Ok(json!({"RecordCountInfo":{"TotalCount":0},"RecordList":[]}));
      }
      _ => Error::Rejected,
    });
  }
  Ok(response)
}

async fn cf(
  client: &CloudflareProvider,
  provider: &Provider,
  method: &str,
  suffix: &str,
  body: Option<Value>,
) -> Result<Value, Error> {
  let Provider::Cloudflare { zone_id } = provider else {
    return Err(Error::Invalid);
  };
  let url = format!("{}/zones/{zone_id}/dns_records{suffix}", client.base_url);
  let payload = body.map(|v| v.to_string());
  let v = send(method, &url, &client.auth(), payload.as_deref()).await?;
  match v["success"].as_bool() {
    Some(true) => Ok(v),
    Some(false) => Err(Error::Rejected),
    None => Err(Error::Incomplete),
  }
}

fn id(value: &Value) -> Result<String, Error> {
  let s = match value {
    Value::String(s) => s.clone(),
    Value::Number(n) if n.is_u64() => n.to_string(),
    _ => return Err(Error::Incomplete),
  };
  if !valid_id(&s) {
    return Err(Error::Incomplete);
  }
  Ok(s)
}

// Refuse partial result sets instead of guessing that a record is absent.
fn single<'a>(list: &'a Value, count: &Value) -> Result<Option<&'a Value>, Error> {
  let rows = list.as_array().ok_or(Error::Incomplete)?;
  if count.as_u64() != Some(rows.len() as u64) {
    return Err(Error::Incomplete);
  }
  match rows.as_slice() {
    [] => Ok(None),
    [one] => Ok(Some(one)),
    _ => Err(Error::Conflict),
  }
}

impl BusinessDns {
  /// Empty, one exact match, or an error. Never treat unknown records as empty.
  pub(super) async fn lookup(&self, host: &str) -> Result<Option<String>, Error> {
    let p = &self.policy;
    let sub = p.relative(host).map_err(|_| Error::Invalid)?;
    let (kind, value) = p.target.parts();
    let (record_id, exact) = match &self.client {
      Client::Ali(c) => {
        let data = ali(
          c,
          &[
            ("Action", "DescribeDomainRecords".into()),
            ("DomainName", p.zone.clone()),
            ("RRKeyWord", sub.into()),
            ("PageNumber", "1".into()),
            ("PageSize", "100".into()),
          ],
        )
        .await?;
        let rows = data["DomainRecords"]["Record"]
          .as_array()
          .ok_or(Error::Incomplete)?;
        if data["TotalCount"].as_u64() != Some(rows.len() as u64) {
          return Err(Error::Incomplete);
        }
        let mut exact = rows.iter().filter(|row| row["RR"] == sub);
        let Some(r) = exact.next() else {
          return Ok(None);
        };
        if exact.next().is_some() {
          return Err(Error::Conflict);
        }
        (
          id(&r["RecordId"])?,
          r["RR"] == sub
            && r["DomainName"] == p.zone
            && r["Type"] == kind
            && r["Value"] == value
            && r["TTL"] == p.ttl
            && r["Line"] == "default"
            && r["Status"] == "ENABLE"
            && r["Locked"] == false,
        )
      }
      Client::Cloudflare(c) => {
        let data = cf(
          c,
          &p.provider,
          "GET",
          &format!("?name={host}&per_page=100"),
          None,
        )
        .await?;
        let Some(r) = single(&data["result"], &data["result_info"]["total_count"])? else {
          return Ok(None);
        };
        (
          id(&r["id"])?,
          r["name"] == host
            && r["type"] == kind
            && r["content"] == value
            && r["ttl"] == p.ttl
            && r["proxied"] == false,
        )
      }
      Client::Pod(c) => {
        let data = pod(
          c,
          "DescribeRecordList",
          json!({"Domain":p.zone,"Subdomain":sub,"Limit":100}),
        )
        .await?;
        let Some(r) = single(&data["RecordList"], &data["RecordCountInfo"]["TotalCount"])? else {
          return Ok(None);
        };
        (
          id(&r["RecordId"])?,
          r["Name"] == sub
            && r["Type"] == kind
            && r["Value"] == value
            && r["TTL"] == p.ttl
            && r["LineId"] == "0"
            && r["Status"] == "ENABLE"
            && r
              .get("Locked")
              .is_none_or(|locked| locked.is_null() || *locked == 0 || *locked == false),
        )
      }
    };
    if !exact {
      return Err(Error::Conflict);
    }
    Ok(Some(record_id))
  }

  pub(super) async fn create(&self, host: &str) -> Result<String, Error> {
    let p = &self.policy;
    let sub = p.relative(host).map_err(|_| Error::Invalid)?;
    let (kind, value) = p.target.parts();
    match &self.client {
      Client::Ali(c) => {
        let data = ali(
          c,
          &[
            ("Action", "AddDomainRecord".into()),
            ("DomainName", p.zone.clone()),
            ("RR", sub.into()),
            ("Type", kind.into()),
            ("Value", value),
            ("TTL", p.ttl.to_string()),
          ],
        )
        .await?;
        id(&data["RecordId"])
      }
      Client::Cloudflare(c) => {
        let data = cf(
          c,
          &p.provider,
          "POST",
          "",
          Some(json!({"name":host,"type":kind,"content":value,"ttl":p.ttl,"proxied":false})),
        )
        .await?;
        id(&data["result"]["id"])
      }
      Client::Pod(c) => {
        let data=pod(c,"CreateRecord",json!({"Domain":p.zone,"SubDomain":sub,"RecordType":kind,"RecordLine":"默认","Value":value,"TTL":p.ttl})).await?;
        id(&data["RecordId"])
      }
    }
  }

  pub(super) async fn delete(&self, record_id: &str) -> Result<(), Error> {
    if !valid_id(record_id) {
      return Err(Error::Invalid);
    }
    let p = &self.policy;
    let deleted = match &self.client {
      Client::Ali(c) => {
        let data = ali(
          c,
          &[
            ("Action", "DeleteDomainRecord".into()),
            ("RecordId", record_id.into()),
          ],
        )
        .await?;
        id(&data["RecordId"])?
      }
      Client::Cloudflare(c) => {
        let data = cf(c, &p.provider, "DELETE", &format!("/{record_id}"), None).await?;
        id(&data["result"]["id"])?
      }
      Client::Pod(c) => {
        let number = record_id.parse::<u64>().map_err(|_| Error::Invalid)?;
        if number.to_string() != record_id {
          return Err(Error::Invalid);
        }
        let data = pod(
          c,
          "DeleteRecord",
          json!({"Domain":p.zone,"RecordId":number}),
        )
        .await?;
        id(&data["RequestId"])?;
        return Ok(());
      }
    };
    if deleted != record_id {
      return Err(Error::Incomplete);
    }
    Ok(())
  }
}
