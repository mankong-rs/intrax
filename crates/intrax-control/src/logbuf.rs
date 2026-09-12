//! 把 WARN/ERROR 级 tracing 事件写入 ClientState 事件环。

use std::sync::Arc;

use tracing::{Event, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;

use crate::state::ClientState;

pub struct EventLogLayer {
  state: Arc<ClientState>,
}

impl EventLogLayer {
  pub fn new(state: Arc<ClientState>) -> Self {
    Self { state }
  }
}

impl<S: Subscriber> Layer<S> for EventLogLayer {
  fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
    let meta = event.metadata();
    let level = meta.level().as_str();
    if level != "WARN" && level != "ERROR" {
      return;
    }
    let mut visitor = MessageVisitor(String::new());
    event.record(&mut visitor);
    self.state.push_event(level, meta.target(), visitor.0);
  }
}

struct MessageVisitor(String);

impl tracing::field::Visit for MessageVisitor {
  fn record_debug(&mut self, _field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
    self.0.push_str(&format!("{value:?}"));
  }
  fn record_str(&mut self, _field: &tracing::field::Field, value: &str) {
    self.0.push_str(value);
  }
}
