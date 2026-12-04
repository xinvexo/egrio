#[repr(transparent)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectionProfile(windows_core::IUnknown);
windows_core::imp::interface_hierarchy!(
    ConnectionProfile,
    windows_core::IUnknown,
    windows_core::IInspectable
);
impl windows_core::RuntimeType for ConnectionProfile {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_class::<Self, IConnectionProfile>();
}
unsafe impl windows_core::Interface for ConnectionProfile {
    type Vtable = <IConnectionProfile as windows_core::Interface>::Vtable;
    const IID: windows_core::GUID = <IConnectionProfile as windows_core::Interface>::IID;
}
impl core::ops::Deref for ConnectionProfile {
    type Target = IConnectionProfile;
    fn deref(&self) -> &Self::Target {
        unsafe { core::mem::transmute(self) }
    }
}
impl windows_core::RuntimeName for ConnectionProfile {
    const NAME: &'static str = "Windows.Networking.Connectivity.ConnectionProfile";
}
unsafe impl Send for ConnectionProfile {}
unsafe impl Sync for ConnectionProfile {}
windows_core::imp::define_interface!(
    IConnectionProfile,
    IConnectionProfile_Vtbl,
    0x71ba143c_598e_49d0_84eb_8febaedcc195
);
impl windows_core::RuntimeType for IConnectionProfile {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_interface::<Self>();
}
impl IConnectionProfile {
    pub fn GetNetworkConnectivityLevel(&self) -> windows_core::Result<NetworkConnectivityLevel> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).GetNetworkConnectivityLevel)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .map(|| result__)
        }
    }
    pub fn NetworkAdapter(&self) -> windows_core::Result<NetworkAdapter> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).NetworkAdapter)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .and_then(|| windows_core::imp::Type::from_abi(result__))
        }
    }
}
#[repr(C)]
pub struct IConnectionProfile_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    ProfileName: usize,
    pub GetNetworkConnectivityLevel: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut NetworkConnectivityLevel,
    ) -> windows_core::HRESULT,
    GetNetworkNames: usize,
    GetConnectionCost: usize,
    GetDataPlanStatus: usize,
    pub NetworkAdapter: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_interface!(
    INetworkAdapter,
    INetworkAdapter_Vtbl,
    0x3b542e03_5388_496c_a8a3_affd39aec2e6
);
impl windows_core::RuntimeType for INetworkAdapter {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_interface::<Self>();
}
impl INetworkAdapter {
    pub fn NetworkAdapterId(&self) -> windows_core::Result<windows_core::GUID> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).NetworkAdapterId)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .map(|| result__)
        }
    }
}
#[repr(C)]
pub struct INetworkAdapter_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    OutboundMaxBitsPerSecond: usize,
    InboundMaxBitsPerSecond: usize,
    IanaInterfaceType: usize,
    NetworkItem: usize,
    pub NetworkAdapterId: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut windows_core::GUID,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_interface!(
    INetworkInformationStatics,
    INetworkInformationStatics_Vtbl,
    0x5074f851_950d_4165_9c15_365619481eea
);
impl windows_core::RuntimeType for INetworkInformationStatics {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_interface::<Self>();
}
#[repr(C)]
pub struct INetworkInformationStatics_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub GetConnectionProfiles: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_interface!(
    INetworkOperatorTetheringManager,
    INetworkOperatorTetheringManager_Vtbl,
    0xd45a8da0_0e86_4d98_8ba4_dd70d4b764d3
);
impl windows_core::RuntimeType for INetworkOperatorTetheringManager {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_interface::<Self>();
}
impl INetworkOperatorTetheringManager {
    pub fn TetheringOperationalState(&self) -> windows_core::Result<TetheringOperationalState> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).TetheringOperationalState)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .map(|| result__)
        }
    }
    pub fn StartTetheringAsync(
        &self,
    ) -> windows_core::Result<
        windows_future::IAsyncOperation<NetworkOperatorTetheringOperationResult>,
    > {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).StartTetheringAsync)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .and_then(|| windows_core::imp::Type::from_abi(result__))
        }
    }
    pub fn StopTetheringAsync(
        &self,
    ) -> windows_core::Result<
        windows_future::IAsyncOperation<NetworkOperatorTetheringOperationResult>,
    > {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).StopTetheringAsync)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .and_then(|| windows_core::imp::Type::from_abi(result__))
        }
    }
}
#[repr(C)]
pub struct INetworkOperatorTetheringManager_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    MaxClientCount: usize,
    ClientCount: usize,
    pub TetheringOperationalState: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut TetheringOperationalState,
    ) -> windows_core::HRESULT,
    GetCurrentAccessPointConfiguration: usize,
    ConfigureAccessPointAsync: usize,
    pub StartTetheringAsync: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub StopTetheringAsync: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_interface!(
    INetworkOperatorTetheringManagerStatics2,
    INetworkOperatorTetheringManagerStatics2_Vtbl,
    0x5b235412_35f0_49e7_9b08_16d278fbaa42
);
impl windows_core::RuntimeType for INetworkOperatorTetheringManagerStatics2 {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_interface::<Self>();
}
#[repr(C)]
pub struct INetworkOperatorTetheringManagerStatics2_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    GetTetheringCapabilityFromConnectionProfile: usize,
    pub CreateFromConnectionProfile: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_interface!(
    INetworkOperatorTetheringOperationResult,
    INetworkOperatorTetheringOperationResult_Vtbl,
    0xebd203a1_01ba_476d_b4b3_bf3d12c8f80c
);
impl windows_core::RuntimeType for INetworkOperatorTetheringOperationResult {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_interface::<Self>();
}
impl INetworkOperatorTetheringOperationResult {
    pub fn Status(&self) -> windows_core::Result<TetheringOperationStatus> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).Status)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .map(|| result__)
        }
    }
    pub fn AdditionalErrorMessage(&self) -> windows_core::Result<String> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).AdditionalErrorMessage)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .map(|| {
                let hstring: windows_core::HSTRING = core::mem::transmute(result__);
                hstring.to_string_lossy()
            })
        }
    }
}
#[repr(C)]
pub struct INetworkOperatorTetheringOperationResult_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub Status: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut TetheringOperationStatus,
    ) -> windows_core::HRESULT,
    pub AdditionalErrorMessage: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
#[repr(transparent)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkAdapter(windows_core::IUnknown);
windows_core::imp::interface_hierarchy!(
    NetworkAdapter,
    windows_core::IUnknown,
    windows_core::IInspectable
);
impl windows_core::RuntimeType for NetworkAdapter {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_class::<Self, INetworkAdapter>();
}
unsafe impl windows_core::Interface for NetworkAdapter {
    type Vtable = <INetworkAdapter as windows_core::Interface>::Vtable;
    const IID: windows_core::GUID = <INetworkAdapter as windows_core::Interface>::IID;
}
impl core::ops::Deref for NetworkAdapter {
    type Target = INetworkAdapter;
    fn deref(&self) -> &Self::Target {
        unsafe { core::mem::transmute(self) }
    }
}
impl windows_core::RuntimeName for NetworkAdapter {
    const NAME: &'static str = "Windows.Networking.Connectivity.NetworkAdapter";
}
unsafe impl Send for NetworkAdapter {}
unsafe impl Sync for NetworkAdapter {}
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NetworkConnectivityLevel(pub i32);
impl NetworkConnectivityLevel {
    pub const None: Self = Self(0);
}
impl windows_core::imp::TypeKind for NetworkConnectivityLevel {
    type TypeKind = windows_core::imp::CopyType;
}
impl windows_core::RuntimeType for NetworkConnectivityLevel {
    const SIGNATURE: windows_core::imp::ConstBuffer = windows_core::imp::ConstBuffer::from_slice(
        b"enum(Windows.Networking.Connectivity.NetworkConnectivityLevel;i4)",
    );
}
pub struct NetworkInformation;
impl NetworkInformation {
    pub fn GetConnectionProfiles(
    ) -> windows_core::Result<windows_collections::IVectorView<ConnectionProfile>> {
        Self::INetworkInformationStatics(|this| unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(this).GetConnectionProfiles)(
                windows_core::Interface::as_raw(this),
                &mut result__,
            )
            .and_then(|| windows_core::imp::Type::from_abi(result__))
        })
    }
    fn INetworkInformationStatics<
        R,
        F: FnOnce(&INetworkInformationStatics) -> windows_core::Result<R>,
    >(
        callback: F,
    ) -> windows_core::Result<R> {
        static SHARED: windows_core::imp::FactoryCache<
            NetworkInformation,
            INetworkInformationStatics,
        > = windows_core::imp::FactoryCache::new();
        SHARED.call(callback)
    }
}
impl windows_core::RuntimeName for NetworkInformation {
    const NAME: &'static str = "Windows.Networking.Connectivity.NetworkInformation";
}
#[repr(transparent)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkOperatorTetheringManager(windows_core::IUnknown);
windows_core::imp::interface_hierarchy!(
    NetworkOperatorTetheringManager,
    windows_core::IUnknown,
    windows_core::IInspectable
);
impl NetworkOperatorTetheringManager {
    pub fn CreateFromConnectionProfile<P0>(profile: P0) -> windows_core::Result<Self>
    where
        P0: windows_core::Param<ConnectionProfile>,
    {
        Self::INetworkOperatorTetheringManagerStatics2(|this| unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(this).CreateFromConnectionProfile)(
                windows_core::Interface::as_raw(this),
                profile.param().abi(),
                &mut result__,
            )
            .and_then(|| windows_core::imp::Type::from_abi(result__))
        })
    }
    fn INetworkOperatorTetheringManagerStatics2<
        R,
        F: FnOnce(&INetworkOperatorTetheringManagerStatics2) -> windows_core::Result<R>,
    >(
        callback: F,
    ) -> windows_core::Result<R> {
        static SHARED: windows_core::imp::FactoryCache<
            NetworkOperatorTetheringManager,
            INetworkOperatorTetheringManagerStatics2,
        > = windows_core::imp::FactoryCache::new();
        SHARED.call(callback)
    }
}
impl windows_core::RuntimeType for NetworkOperatorTetheringManager {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_class::<Self, INetworkOperatorTetheringManager>();
}
unsafe impl windows_core::Interface for NetworkOperatorTetheringManager {
    type Vtable = <INetworkOperatorTetheringManager as windows_core::Interface>::Vtable;
    const IID: windows_core::GUID =
        <INetworkOperatorTetheringManager as windows_core::Interface>::IID;
}
impl core::ops::Deref for NetworkOperatorTetheringManager {
    type Target = INetworkOperatorTetheringManager;
    fn deref(&self) -> &Self::Target {
        unsafe { core::mem::transmute(self) }
    }
}
impl windows_core::RuntimeName for NetworkOperatorTetheringManager {
    const NAME: &'static str =
        "Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager";
}
#[repr(transparent)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkOperatorTetheringOperationResult(windows_core::IUnknown);
windows_core::imp::interface_hierarchy!(
    NetworkOperatorTetheringOperationResult,
    windows_core::IUnknown,
    windows_core::IInspectable
);
impl windows_core::RuntimeType for NetworkOperatorTetheringOperationResult {
    const SIGNATURE: windows_core::imp::ConstBuffer = windows_core::imp::ConstBuffer::for_class::<
        Self,
        INetworkOperatorTetheringOperationResult,
    >();
}
unsafe impl windows_core::Interface for NetworkOperatorTetheringOperationResult {
    type Vtable = <INetworkOperatorTetheringOperationResult as windows_core::Interface>::Vtable;
    const IID: windows_core::GUID =
        <INetworkOperatorTetheringOperationResult as windows_core::Interface>::IID;
}
impl core::ops::Deref for NetworkOperatorTetheringOperationResult {
    type Target = INetworkOperatorTetheringOperationResult;
    fn deref(&self) -> &Self::Target {
        unsafe { core::mem::transmute(self) }
    }
}
impl windows_core::RuntimeName for NetworkOperatorTetheringOperationResult {
    const NAME: &'static str =
        "Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult";
}
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TetheringOperationStatus(pub i32);
impl TetheringOperationStatus {
    pub const Success: Self = Self(0);
}
impl windows_core::imp::TypeKind for TetheringOperationStatus {
    type TypeKind = windows_core::imp::CopyType;
}
impl windows_core::RuntimeType for TetheringOperationStatus {
    const SIGNATURE: windows_core::imp::ConstBuffer = windows_core::imp::ConstBuffer::from_slice(
        b"enum(Windows.Networking.NetworkOperators.TetheringOperationStatus;i4)",
    );
}
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TetheringOperationalState(pub i32);
impl TetheringOperationalState {
    pub const On: Self = Self(1);
    pub const Off: Self = Self(2);
    pub const InTransition: Self = Self(3);
}
impl windows_core::imp::TypeKind for TetheringOperationalState {
    type TypeKind = windows_core::imp::CopyType;
}
impl windows_core::RuntimeType for TetheringOperationalState {
    const SIGNATURE: windows_core::imp::ConstBuffer = windows_core::imp::ConstBuffer::from_slice(
        b"enum(Windows.Networking.NetworkOperators.TetheringOperationalState;i4)",
    );
}
