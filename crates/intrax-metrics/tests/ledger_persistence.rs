use std::sync::atomic::Ordering;

use intrax_metrics::MetricsRegistry;
use intrax_metrics::ledger::Ledger;

#[test]
fn totals_survive_reopen_and_continue() {
  let dir = std::env::temp_dir().join(format!("intrax-ledger-it-{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&dir);

  // 第一段进程：产生 100 egress 并落账
  {
    let reg = MetricsRegistry::new();
    reg.register_tunnel("tcp:2222");
    reg
      .tunnel("tcp:2222")
      .unwrap()
      .bytes_egress
      .fetch_add(100, Ordering::Relaxed);
    let ledger = Ledger::open(&dir).unwrap();
    ledger.flush(&reg, 1_000).unwrap();
  }

  // 第二段进程：重开账本 → 恢复 → 再加 50 → flush
  let reg2 = MetricsRegistry::new();
  let ledger2 = Ledger::open(&dir).unwrap();
  ledger2.restore_into(&reg2).unwrap();
  let t = reg2.tunnel("tcp:2222").unwrap();
  assert_eq!(t.bytes_egress.load(Ordering::Relaxed), 100);
  t.bytes_egress.fetch_add(50, Ordering::Relaxed);
  ledger2.flush(&reg2, 1_060).unwrap();

  // 区间 [0, 2000) 总量 = 150
  let rep = ledger2.aggregate(0, 2_000).unwrap();
  assert_eq!(rep.tunnels["tcp:2222"].egress, 150);

  // 累计快照 = 150
  assert_eq!(ledger2.totals().tunnels["tcp:2222"].egress, 150);

  let _ = std::fs::remove_dir_all(&dir);
}
