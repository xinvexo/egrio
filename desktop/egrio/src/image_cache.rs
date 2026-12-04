//! Decoded app icons, keyed by the identity of their shared PNG bytes.
//! Each cached entry holds a `Weak<[u8]>` so the `Arc` allocation stays
//! reserved for as long as the icon is cached; dead entries are swept on
//! insertion.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::{Arc, Weak};

use egrio_ui::node::Image;

pub(crate) struct ImageCache<T> {
    entries: RefCell<HashMap<usize, (Weak<[u8]>, T)>>,
}

impl<T: Clone> ImageCache<T> {
    pub(crate) fn new() -> Self {
        Self {
            entries: RefCell::new(HashMap::new()),
        }
    }

    pub(crate) fn try_get_or_insert<E>(
        &self,
        image: &Image,
        decode: impl FnOnce(&[u8]) -> Result<T, E>,
    ) -> Result<T, E> {
        let key = Arc::as_ptr(&image.0) as *const u8 as usize;
        if let Some(cached) = self
            .entries
            .borrow()
            .get(&key)
            .map(|(_, value)| value.clone())
        {
            return Ok(cached);
        }
        let decoded = decode(&image.0)?;
        let mut entries = self.entries.borrow_mut();
        entries.retain(|_, (weak, _)| weak.strong_count() > 0);
        entries.insert(key, (Arc::downgrade(&image.0), decoded.clone()));
        Ok(decoded)
    }

    #[cfg(windows)]
    pub(crate) fn clear(&self) {
        self.entries.borrow_mut().clear();
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(crate) fn get_or_insert(
        &self,
        image: &Image,
        decode: impl FnOnce(&[u8]) -> Option<T>,
    ) -> Option<T> {
        self.try_get_or_insert(image, |bytes| decode(bytes).ok_or(()))
            .ok()
    }
}
