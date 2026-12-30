use std::cell::RefCell;

type WriteHook = Box<dyn FnOnce()>;

thread_local! {
    static AFTER_WRITE: RefCell<Option<WriteHook>> = RefCell::new(None);
}

pub fn after_next_write(hook: impl FnOnce() + 'static) {
    AFTER_WRITE.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

pub(super) fn after_write() {
    if let Some(hook) = AFTER_WRITE.with(|slot| slot.borrow_mut().take()) {
        hook();
    }
}
