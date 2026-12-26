#[cxx::bridge]
pub mod ffi {
    unsafe extern "C++" {
        include!("LIEF/rust/PE/signature/SpcIndirectData.hpp");
        include!("LIEF/rust/COFF/Section.hpp");

        type Span = crate::utils::ffi::Span;
        type PE_Binary = crate::pe::binary::ffi::PE_Binary;
        type PE_ContentInfo_Content =
            crate::pe::signature::content_info::ffi::PE_ContentInfo_Content;

        type PE_SpcIndirectData;

        fn digest(self: &PE_SpcIndirectData) -> Span;
        #[Self = "PE_SpcIndirectData"]
        fn classof(info: &PE_ContentInfo_Content) -> bool;
        fn digest_algorithm(self: &PE_SpcIndirectData) -> u32;
        fn page_hash_algorithm(self: &PE_SpcIndirectData) -> u32;
        fn page_hash_count(self: &PE_SpcIndirectData) -> usize;
        fn page_hash_offset(self: &PE_SpcIndirectData, index: usize) -> u32;
        fn page_hash_digest(self: &PE_SpcIndirectData, index: usize) -> Span;
        fn verify_page_hashes(self: &PE_SpcIndirectData, pe: &PE_Binary) -> bool;
        fn file(self: &PE_SpcIndirectData) -> UniquePtr<CxxString>;
        fn url(self: &PE_SpcIndirectData) -> UniquePtr<CxxString>;
    }
    impl UniquePtr<PE_SpcIndirectData> {}
}
