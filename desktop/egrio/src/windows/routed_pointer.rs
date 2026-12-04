//! A control may handle a pointer event before ordinary XAML handlers see
//! it: RichEdit does its own, a menu's sub item the pointer's coming over
//! it. Observe them through AddHandler(..., handledEventsToo: true).
//!
//! The handler is the SDK's PointerEventHandler, boxed as IReference<T> as
//! Microsoft's AddHandler example specifies. WinRT requires a delegate's
//! type signature to be `delegate({IID})`, distinct from an interface's
//! `{IID}`, so the boxed handler has the identity XAML expects. The ABI and
//! IID are from Microsoft.UI.Xaml.winmd; signature and boxing follow
//! Microsoft's WinRT type system and AddHandler reference.

use std::ffi::c_void;

use windows_core::imp::{ConstBuffer, DelegateBox};
use windows_core::{IUnknown_Vtbl, Interface, Ref, Result, RuntimeType, HRESULT};
use windows_reference::IReference;

use super::bindings::{IUIElement, PointerRoutedEventArgs, RoutedEvent};

windows_core::imp::define_interface!(
    PointerDelegate,
    PointerVTable,
    0xa48a71e1_8bb4_5597_9e31_903a3f6a04fb
);

impl RuntimeType for PointerDelegate {
    const SIGNATURE: ConstBuffer = ConstBuffer::new()
        .push_slice(b"delegate(")
        .push_other(ConstBuffer::for_interface::<Self>())
        .push_slice(b")");
}

#[repr(C)]
pub struct PointerVTable {
    base: IUnknown_Vtbl,
    invoke: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) -> HRESULT,
}

struct Handler<F>(std::marker::PhantomData<F>);
impl<F: Fn(&PointerRoutedEventArgs) + 'static> Handler<F> {
    const VTABLE: PointerVTable = PointerVTable {
        base: IUnknown_Vtbl {
            QueryInterface: DelegateBox::<PointerDelegate, F>::QueryInterface,
            AddRef: DelegateBox::<PointerDelegate, F>::AddRef,
            Release: DelegateBox::<PointerDelegate, F>::Release,
        },
        invoke: Self::invoke,
    };

    unsafe extern "system" fn invoke(
        this: *mut c_void,
        _sender: *mut c_void,
        args: *mut c_void,
    ) -> HRESULT {
        unsafe {
            let boxed = &*this.cast::<DelegateBox<PointerDelegate, F>>();
            let args = std::mem::transmute::<*mut c_void, Ref<PointerRoutedEventArgs>>(args);
            if let Ok(args) = args.ok() {
                (boxed.invoke)(args);
            }
        }
        HRESULT(0)
    }
}

pub struct Listener {
    element: IUIElement,
    event: RoutedEvent,
    handler: IReference<PointerDelegate>,
}

impl Listener {
    pub fn new<F: Fn(&PointerRoutedEventArgs) + 'static>(
        element: &IUIElement,
        event: RoutedEvent,
        callback: F,
    ) -> Result<Self> {
        let boxed = DelegateBox::<PointerDelegate, F>::new(&Handler::<F>::VTABLE, callback);
        let delegate = unsafe { PointerDelegate::from_raw(Box::into_raw(Box::new(boxed)).cast()) };
        let handler = IReference::from(delegate);
        element.AddHandler(&event, &handler, true)?;
        Ok(Self {
            element: element.clone(),
            event,
            handler,
        })
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = self.element.RemoveHandler(&self.event, &self.handler);
    }
}
