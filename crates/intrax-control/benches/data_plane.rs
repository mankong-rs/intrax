use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};

use intrax_control::registry::TunnelRegistry;
use intrax_control::udp::encode_frame;
use intrax_core::{TunnelKey, TunnelSelector, TunnelSpec, TunnelType};

fn bench_udp_encode_frame_1k(c: &mut Criterion) {
  let payload = vec![0u8; 1024];
  c.bench_function("udp_encode_frame_1k", |b| {
    b.iter(|| encode_frame(black_box(7), black_box(&payload)))
  });
}

fn spec(port: u16) -> TunnelSpec {
  TunnelSpec {
    tunnel_type: TunnelType::Tcp,
    local_host: "127.0.0.1".into(),
    local_port: 80,
    public_port: Some(port),
    domain: None,
    tls_terminate: false,
    group: None,
    extra: vec![],
  }
}

fn bench_registry_register_100(c: &mut Criterion) {
  c.bench_function("registry_register_100", |b| {
    b.iter(|| {
      let mut r = TunnelRegistry::new();
      for i in 0..100u16 {
        r.register(&spec(20000 + i), "c").unwrap();
      }
    })
  });
}

fn bench_registry_get_hit(c: &mut Criterion) {
  let mut r = TunnelRegistry::new();
  for i in 0..100u16 {
    r.register(&spec(20000 + i), "c").unwrap();
  }
  let key = TunnelKey {
    tunnel_type: TunnelType::Tcp,
    selector: TunnelSelector::Port(20050),
  };
  c.bench_function("registry_get_hit", |b| {
    b.iter(|| r.get(black_box(&key)).is_some())
  });
}

criterion_group!(
  benches,
  bench_udp_encode_frame_1k,
  bench_registry_register_100,
  bench_registry_get_hit
);
criterion_main!(benches);
