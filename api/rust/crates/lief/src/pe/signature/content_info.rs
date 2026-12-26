use std::marker::PhantomData;

use lief_ffi as ffi;

use crate::common::{AsFFI, FromFFI, into_optional};
use crate::pe::Algorithms;
use crate::pe::Binary;
use crate::to_slice;

pub struct ContentInfo<'a> {
    ptr: cxx::UniquePtr<ffi::PE_ContentInfo>,
    _owner: PhantomData<&'a ffi::PE_Signature>,
}

/// ContentInfo as described in the RFC2315 <https://tools.ietf.org/html/rfc2315#section-7>
impl ContentInfo<'_> {
    /// Return the OID that describes the content wrapped by this object.
    /// It should match `SPC_INDIRECT_DATA_OBJID` (`1.3.6.1.4.1.311.2.1.4`)
    pub fn content_type(&self) -> String {
        self.ptr.content_type().to_string()
    }

    pub fn value(&self) -> Option<Content<'_>> {
        into_optional(self.ptr.value())
    }

    /// Return the digest (authentihash) if the underlying content type is `SPC_INDIRECT_DATA_OBJID`
    /// Otherwise, return an empty vector
    pub fn digest(&self) -> Vec<u8> {
        Vec::from(self.ptr.digest().as_slice())
    }

    /// Return the digest used to hash the file
    pub fn digest_algorithm(&self) -> Algorithms {
        Algorithms::from(self.ptr.digest_algorithm())
    }
}

impl std::fmt::Debug for ContentInfo<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContentInfo")
            .field("content_type", &self.content_type())
            .finish()
    }
}

impl<'a> FromFFI<ffi::PE_ContentInfo> for ContentInfo<'a> {
    fn from_ffi(ptr: cxx::UniquePtr<ffi::PE_ContentInfo>) -> Self {
        ContentInfo {
            ptr,
            _owner: PhantomData,
        }
    }
}

#[derive(Debug)]
pub enum Content<'a> {
    SpcIndirectData(SpcIndirectData<'a>),
    PKCS9TSTInfo(PKCS9TSTInfo<'a>),
    Generic(Generic<'a>),
}

impl<'a> FromFFI<ffi::PE_ContentInfo_Content> for Content<'a> {
    fn from_ffi(ffi_entry: cxx::UniquePtr<ffi::PE_ContentInfo_Content>) -> Self {
        unsafe {
            let content_ref = ffi_entry.as_ref().unwrap();
            if ffi::PE_SpcIndirectData::classof(content_ref) {
                let raw = {
                    type From = cxx::UniquePtr<ffi::PE_ContentInfo_Content>;
                    type To = cxx::UniquePtr<ffi::PE_SpcIndirectData>;
                    std::mem::transmute::<From, To>(ffi_entry)
                };
                Content::SpcIndirectData(SpcIndirectData::from_ffi(raw))
            } else if ffi::PE_PKCS9TSTInfo::classof(content_ref) {
                let raw = {
                    type From = cxx::UniquePtr<ffi::PE_ContentInfo_Content>;
                    type To = cxx::UniquePtr<ffi::PE_PKCS9TSTInfo>;
                    std::mem::transmute::<From, To>(ffi_entry)
                };
                Content::PKCS9TSTInfo(PKCS9TSTInfo::from_ffi(raw))
            } else {
                let raw = {
                    type From = cxx::UniquePtr<ffi::PE_ContentInfo_Content>;
                    type To = cxx::UniquePtr<ffi::PE_GenericContent>;
                    std::mem::transmute::<From, To>(ffi_entry)
                };
                Content::Generic(Generic::from_ffi(raw))
            }
        }
    }
}

pub trait ContentTrait {
    #[doc(hidden)]
    fn as_generic(&self) -> &ffi::PE_ContentInfo_Content;

    /// Return the OID that describes this content info.
    /// In the case of the PE authenticode, it should return `SPC_INDIRECT_DATA_OBJID (1.3.6.1.4.1.311.2.1.4)`
    fn content_type(&self) -> String {
        self.as_generic().content_type().to_string()
    }
}

pub struct SpcIndirectData<'a> {
    ptr: cxx::UniquePtr<ffi::PE_SpcIndirectData>,
    _owner: PhantomData<&'a ffi::PE_ContentInfo>,
}

/// Entry in the signed PE page hash table.
#[derive(Debug)]
pub struct PageHash<'a> {
    /// File offset of the hashed data.
    pub offset: u32,

    /// Page digest.
    pub digest: &'a [u8],
}

impl SpcIndirectData<'_> {
    pub fn file(&self) -> String {
        self.ptr.file().to_string()
    }

    pub fn url(&self) -> String {
        self.ptr.url().to_string()
    }

    /// PE's authentihash
    ///
    /// See: [`crate::pe::Binary::authentihash`]
    pub fn digest(&self) -> &[u8] {
        to_slice!(self.ptr.digest());
    }

    /// Digest used to hash the file
    pub fn digest_algorithm(&self) -> Algorithms {
        Algorithms::from(self.ptr.digest_algorithm())
    }

    /// Algorithm of the page hashes.
    pub fn page_hash_algorithm(&self) -> Algorithms {
        Algorithms::from(self.ptr.page_hash_algorithm())
    }

    /// Entries in the signed page hash table.
    ///
    /// The table starts with PE headers and the last entry records the end of the
    /// last hashed section. This is expected to have an (all)zero digest.
    pub fn page_hashes(&self) -> impl ExactSizeIterator<Item = PageHash<'_>> + '_ {
        (0..self.ptr.page_hash_count()).map(|index| {
            let entry = self.ptr.page_hash_digest(index);
            let digest = unsafe { std::slice::from_raw_parts(entry.ptr, entry.size as usize) };
            PageHash {
                offset: self.ptr.page_hash_offset(index),
                digest,
            }
        })
    }

    /// Check the page hash table against the given PE binary.
    ///
    /// The page hashes are computed like Windows does.
    /// It is then compared to [`SpcIndirectData::page_hashes`] and the function returns
    /// false if the table is missing or if an entry is different.
    ///
    /// For a signature verification, see [`crate::pe::Binary::verify_signature`]
    pub fn verify_page_hashes(&self, pe: &Binary) -> bool {
        self.ptr.verify_page_hashes(pe.as_ffi())
    }
}

impl std::fmt::Debug for SpcIndirectData<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpcIndirectData")
            .field("file", &self.file())
            .field("url", &self.url())
            .field("digest_algorithm", &self.digest_algorithm())
            .finish()
    }
}

impl FromFFI<ffi::PE_SpcIndirectData> for SpcIndirectData<'_> {
    fn from_ffi(cmd: cxx::UniquePtr<ffi::PE_SpcIndirectData>) -> Self {
        Self {
            ptr: cmd,
            _owner: PhantomData,
        }
    }
}

impl ContentTrait for SpcIndirectData<'_> {
    fn as_generic(&self) -> &ffi::PE_ContentInfo_Content {
        self.ptr.as_ref().unwrap().as_ref()
    }
}

/// Interface over the structure described by the OID `1.2.840.113549.1.9.16.1.4`
/// (PKCS #9 `TSTInfo`, [RFC #3161](https://tools.ietf.org/html/rfc3161))
pub struct PKCS9TSTInfo<'a> {
    ptr: cxx::UniquePtr<ffi::PE_PKCS9TSTInfo>,
    _owner: PhantomData<&'a ffi::PE_ContentInfo>,
}

impl PKCS9TSTInfo<'_> {
    /// Version of the structure. It should be `1`
    pub fn version(&self) -> u32 {
        self.ptr.version()
    }

    /// Hash algorithm used to compute the message imprint
    pub fn imprint_algorithm(&self) -> Algorithms {
        Algorithms::from(self.ptr.imprint_algorithm())
    }

    /// Hash of the time-stamped data.
    ///
    /// For an Authenticode timestamp, this is the hash of the
    /// [`crate::pe::signature::SignerInfo::encrypted_digest`] of the signer
    /// being timestamped.
    pub fn message_imprint(&self) -> &[u8] {
        to_slice!(self.ptr.message_imprint());
    }

    /// Raw DER encoding of the `TSTInfo` structure.
    pub fn encoded_content(&self) -> &[u8] {
        to_slice!(self.ptr.encoded_content());
    }

    /// Time at which the timestamp token was created.
    pub fn generation_time(&self) -> Vec<u64> {
        Vec::from(self.ptr.generation_time().as_slice())
    }

    /// Whether the encoded `genTime` contains fractions of seconds
    /// (e.g. `20230222103834.185Z`)
    pub fn has_fractional_seconds(&self) -> bool {
        self.ptr.has_fractional_seconds()
    }
}

impl std::fmt::Debug for PKCS9TSTInfo<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PKCS9TSTInfo")
            .field("version", &self.version())
            .field("imprint_algorithm", &self.imprint_algorithm())
            .field("generation_time", &self.generation_time())
            .field("has_fractional_seconds", &self.has_fractional_seconds())
            .finish()
    }
}

impl FromFFI<ffi::PE_PKCS9TSTInfo> for PKCS9TSTInfo<'_> {
    fn from_ffi(cmd: cxx::UniquePtr<ffi::PE_PKCS9TSTInfo>) -> Self {
        Self {
            ptr: cmd,
            _owner: PhantomData,
        }
    }
}

impl ContentTrait for PKCS9TSTInfo<'_> {
    fn as_generic(&self) -> &ffi::PE_ContentInfo_Content {
        self.ptr.as_ref().unwrap().as_ref()
    }
}

pub struct Generic<'a> {
    ptr: cxx::UniquePtr<ffi::PE_GenericContent>,
    _owner: PhantomData<&'a ffi::PE_ContentInfo>,
}

impl Generic<'_> {
    pub fn raw(&self) -> &[u8] {
        to_slice!(self.ptr.raw());
    }

    pub fn oid(&self) -> String {
        self.ptr.oid().to_string()
    }
}

impl std::fmt::Debug for Generic<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Generic").finish()
    }
}

impl FromFFI<ffi::PE_GenericContent> for Generic<'_> {
    fn from_ffi(cmd: cxx::UniquePtr<ffi::PE_GenericContent>) -> Self {
        Self {
            ptr: cmd,
            _owner: PhantomData,
        }
    }
}

impl ContentTrait for Generic<'_> {
    fn as_generic(&self) -> &ffi::PE_ContentInfo_Content {
        self.ptr.as_ref().unwrap().as_ref()
    }
}
