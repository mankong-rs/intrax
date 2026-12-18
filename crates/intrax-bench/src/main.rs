//! intrax 性能门禁负载生成器（`load`）、本地服务模拟（`target`）与基准 PKI 生成
//! （`gencert`）。仅用于 §7.2 性能/长稳门禁与 nightly 基准，不进入发布产物。

mod certs;
mod h3_load;
mod h3_target;
mod histogram;
mod http_load;
mod http_target;
mod load;
mod pattern;
mod target;

use std::process::ExitCode;

fn usage() -> String {
  "\
intrax-bench —— intrax 性能门禁工具

用法:
  intrax-bench gencert <dir> [--sans localhost,127.0.0.1]
  intrax-bench target --port <P> [--bind 127.0.0.1] [--stats-port <P>]
  intrax-bench load --workload <W> --port <P> [--host 127.0.0.1]
              [--connections N] [--warmup S] [--seconds S] [--chunk B]
    W: download | upload | bidirectional | latency | shortconn | http1 | h2 | h3 | grpc-unary | grpc-bidi

load 与 target 的结果输出为 stdout 上的单行 JSON。"
    .to_string()
}

fn main() -> ExitCode {
  let args: Vec<String> = std::env::args().skip(1).collect();
  if args.iter().any(|a| a == "--help" || a == "-h") {
    println!("{}", usage());
    return ExitCode::SUCCESS;
  }
  let rt = match tokio::runtime::Builder::new_multi_thread()
    .enable_all()
    .build()
  {
    Ok(rt) => rt,
    Err(e) => {
      eprintln!("intrax-bench: failed to start runtime: {e}");
      return ExitCode::from(1);
    }
  };
  let rest = if args.is_empty() { &[][..] } else { &args[1..] };
  match args.first().map(String::as_str) {
    Some("gencert") => rt.block_on(async { certs::gencert(rest) }),
    Some("target") => rt.block_on(target::run(rest)),
    Some("load") => rt.block_on(load::run(rest)),
    _ => {
      eprintln!("{}", usage());
      ExitCode::from(2)
    }
  }
}
