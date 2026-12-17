use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use intrax_core::capability::{Capabilities, Transport, TunnelType};
use intrax_core::msg::{Hello, Message, Ping};
use intrax_core::{Codec, ProtocolVersion};

fn hello_msg() -> Message {
  let mut caps = Capabilities::default();
  caps.transports.insert(Transport::Tcp);
  caps.tunnel_types.insert(TunnelType::Tcp);
  Message::Hello(Hello {
    version: ProtocolVersion::CURRENT,
    token: "bench-token".into(),
    capabilities: caps,
    client_id: Some("bench-client".into()),
    client_version: None,
    client_platform: None,
    client_transport: None,
  })
}

fn bench_frame_encode_hello(c: &mut Criterion) {
  let msg = hello_msg();
  c.bench_function("frame_encode_hello", |b| {
    b.iter(|| Codec::encode(black_box(&msg)).unwrap())
  });
}

fn bench_frame_decode_hello(c: &mut Criterion) {
  let bytes = Codec::encode(&hello_msg()).unwrap();
  c.bench_function("frame_decode_hello", |b| {
    b.iter(|| {
      let (env, _) = Codec::decode(black_box(&bytes)).unwrap();
      Message::from_envelope(env).unwrap()
    })
  });
}

fn bench_round_trip_ping(c: &mut Criterion) {
  let ping = Message::Ping(Ping { seq: 1 });
  c.bench_function("frame_round_trip_ping", |b| {
    b.iter(|| {
      let bytes = Codec::encode(black_box(&ping)).unwrap();
      let (env, _) = Codec::decode(&bytes).unwrap();
      Message::from_envelope(env).unwrap()
    })
  });
}

criterion_group!(
  benches,
  bench_frame_encode_hello,
  bench_frame_decode_hello,
  bench_round_trip_ping
);
criterion_main!(benches);
