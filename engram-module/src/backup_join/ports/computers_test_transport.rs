use serde_json::{json, Value};
use std::{cell::RefCell, rc::Rc};

#[derive(Default)]
struct State {
    reply: Vec<u8>,
    calls: usize,
}

thread_local! {
    static ACTIVE: RefCell<Option<Rc<RefCell<State>>>> = const { RefCell::new(None) };
}

/// Supplies raw replies on the thread driving a synchronous capture.
pub(crate) struct Computers(Rc<RefCell<State>>);

impl Computers {
    pub(crate) fn install() -> Self {
        let state = Rc::new(RefCell::new(State::default()));
        ACTIVE.with(|active| {
            let mut active = active.borrow_mut();
            assert!(active.is_none(), "a reply fixture is already installed");
            *active = Some(state.clone());
        });
        Self(state)
    }

    pub(crate) fn answer(&self, reply: Value) {
        self.0.borrow_mut().reply = serde_json::to_vec(&reply).unwrap();
    }

    pub(crate) fn calls(&self) -> usize {
        self.0.borrow().calls
    }
}

impl Drop for Computers {
    fn drop(&mut self) {
        ACTIVE.with(|active| active.borrow_mut().take());
    }
}

pub(super) fn reply(request: &[u8]) -> Option<Vec<u8>> {
    ACTIVE.with(|active| {
        let active = active.borrow();
        let mut state = active.as_ref()?.borrow_mut();
        assert_eq!(
            serde_json::from_slice::<Value>(request).unwrap(),
            json!({"method": "callosum.computers_read", "params": {}}),
        );
        state.calls += 1;
        Some(state.reply.clone())
    })
}
