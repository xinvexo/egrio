//! Decodes PNG and SVG bytes into WinUI `ImageSource`s: the bytes go into
//! an in-memory COM stream (`SHCreateMemStream`), wrapped as a WinRT random
//! access stream (`CreateRandomAccessStreamOverStream`), which
//! `BitmapImage.SetSource` or `SvgImageSource.SetSourceAsync` decodes.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use egrio_ui::node::Image;
use windows_core::{Interface, Result};
use windows_future::{AsyncOperationCompletedHandler, AsyncStatus, IAsyncOperation};

use super::bindings::{
    BitmapImage, CreateRandomAccessStreamOverStream, IBitmapSource, IRandomAccessStream,
    SHCreateMemStream, SvgImageSource, SvgImageSourceLoadStatus, BSOS_DEFAULT,
};
use crate::image_cache::ImageCache;

#[derive(Clone)]
struct CachedSvg {
    source: SvgImageSource,
    outcome: Rc<Cell<Option<bool>>>,
    on_failed: Rc<RefCell<Vec<Box<dyn FnOnce()>>>>,
}

struct PendingSvg {
    _stream: IRandomAccessStream,
    outcome: Rc<Cell<Option<bool>>>,
    on_failed: Rc<RefCell<Vec<Box<dyn FnOnce()>>>>,
}

thread_local! {
    static FLAGS: ImageCache<CachedSvg> = ImageCache::new();
    static PENDING_SVGS: RefCell<HashMap<u64, PendingSvg>> = RefCell::new(HashMap::new());
    static NEXT_SVG_JOB: Cell<u64> = const { Cell::new(1) };
}

/// Drops cached XAML `SvgImageSource` instances and any in-flight streams
/// before `DXamlCore` tears down.
pub fn clear_tls() {
    FLAGS.with(ImageCache::clear);
    PENDING_SVGS.with(|pending| pending.borrow_mut().clear());
}

fn finish_svg_job(job_id: u64, ok: bool) {
    let entry = PENDING_SVGS.with(|pending| pending.borrow_mut().remove(&job_id));
    if let Some(entry) = entry {
        entry.outcome.set(Some(ok));
        let callbacks: Vec<_> = entry.on_failed.borrow_mut().drain(..).collect();
        if !ok {
            for callback in callbacks {
                callback();
            }
        }
    }
}

fn mem_stream(bytes: &[u8]) -> Result<IRandomAccessStream> {
    // SAFETY: `SHCreateMemStream` copies the slice into its own COM stream.
    let stream = unsafe { SHCreateMemStream(bytes.as_ptr(), bytes.len() as u32) }
        .ok_or_else(windows_core::Error::from_thread)?;
    let mut random: *mut core::ffi::c_void = std::ptr::null_mut();
    // SAFETY: an IStream in, the IID of `IRandomAccessStream`, an out pointer.
    unsafe {
        CreateRandomAccessStreamOverStream(
            stream.as_raw(),
            BSOS_DEFAULT,
            &IRandomAccessStream::IID,
            &mut random,
        )
        .ok()?;
    }
    // SAFETY: `CreateRandomAccessStreamOverStream` returned an owned pointer.
    Ok(unsafe { IRandomAccessStream::from_raw(random) })
}

pub fn bitmap(png: &[u8]) -> Result<BitmapImage> {
    let random = mem_stream(png)?;
    let bitmap = BitmapImage::new()?;
    bitmap.cast::<IBitmapSource>()?.SetSource(&random)?;
    Ok(bitmap)
}

/// Decodes a `4:3` flag SVG at `width × height` logical DIPs, caching the
/// `SvgImageSource` by the `Arc<[u8]>` identity of `image`. Returns `Ok(None)`
/// if this SVG already failed to parse, or invokes `on_failed` on the UI thread
/// if the asynchronous Direct2D parse reports failure.
pub fn flag_svg(
    image: &Image,
    width: f64,
    height: f64,
    on_failed: impl FnOnce() + 'static,
) -> Result<Option<SvgImageSource>> {
    let cached = FLAGS.with(|flags| {
        flags.try_get_or_insert::<windows_core::Error>(image, |bytes| {
            let random = mem_stream(bytes)?;
            let source = SvgImageSource::new()?;
            source.SetRasterizePixelWidth(width)?;
            source.SetRasterizePixelHeight(height)?;
            let outcome: Rc<Cell<Option<bool>>> = Rc::new(Cell::new(None));
            let callbacks: Rc<RefCell<Vec<Box<dyn FnOnce()>>>> = Rc::default();
            let job_id = NEXT_SVG_JOB.with(|next| {
                let id = next.get();
                next.set(id.wrapping_add(1));
                id
            });
            let operation = source.SetSourceAsync(&random)?;
            PENDING_SVGS.with(|pending| {
                pending.borrow_mut().insert(
                    job_id,
                    PendingSvg {
                        _stream: random,
                        outcome: outcome.clone(),
                        on_failed: callbacks.clone(),
                    },
                );
            });
            operation.SetCompleted(&AsyncOperationCompletedHandler::new(
                move |op: windows_core::Ref<IAsyncOperation<SvgImageSourceLoadStatus>>, status| {
                    let ok = matches!(
                        (op.ok(), status),
                        (Ok(op), AsyncStatus::Completed)
                            if op.GetResults() == Ok(SvgImageSourceLoadStatus::Success)
                    );
                    super::on_main(move || finish_svg_job(job_id, ok));
                    Ok(())
                },
            ))?;
            Ok(CachedSvg {
                source,
                outcome,
                on_failed: callbacks,
            })
        })
    })?;
    match cached.outcome.get() {
        Some(false) => Ok(None),
        Some(true) => Ok(Some(cached.source)),
        None => {
            cached.on_failed.borrow_mut().push(Box::new(on_failed));
            Ok(Some(cached.source))
        }
    }
}
