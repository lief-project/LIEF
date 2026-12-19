#[cxx::bridge]
pub mod ffi {
    unsafe extern "C++" {
        include!("LIEF/rust/PE/signature/PKCS9TSTInfo.hpp");

        type Span = crate::utils::ffi::Span;
        type PE_ContentInfo_Content =
            crate::pe::signature::content_info::ffi::PE_ContentInfo_Content;

        type PE_PKCS9TSTInfo;

        fn version(self: &PE_PKCS9TSTInfo) -> u32;
        fn imprint_algorithm(self: &PE_PKCS9TSTInfo) -> u32;
        fn message_imprint(self: &PE_PKCS9TSTInfo) -> Span;
        fn encoded_content(self: &PE_PKCS9TSTInfo) -> Span;
        fn generation_time(self: &PE_PKCS9TSTInfo) -> UniquePtr<CxxVector<u64>>;
        fn has_fractional_seconds(self: &PE_PKCS9TSTInfo) -> bool;

        #[Self = "PE_PKCS9TSTInfo"]
        fn classof(info: &PE_ContentInfo_Content) -> bool;
    }
    impl UniquePtr<PE_PKCS9TSTInfo> {}
}
