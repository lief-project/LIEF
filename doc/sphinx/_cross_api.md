```{eval-rst}
.. |demangle| lief-api:: LIEF.demangle()

    :rust:func:`lief::demangle`
    :py:func:`lief.demangle`
    :cpp:func:`LIEF::demangle`

.. |lief-dump| lief-api:: LIEF.dump()

    :rust:func:`lief::dump`
    :rust:func:`lief::dump_with_limit`
    :py:func:`lief.dump`
    :cpp:func:`LIEF::dump`

.. |lief-u16tou8| lief-api:: LIEF::u16tou8()

    :cpp:func:`LIEF::u16tou8`

.. |get_int_from_virtual_address| lief-api:: LIEF.get_int_from_virtual_address()

    :rust:method:`lief::elf::Binary::get_int_from_virtual_address [struct]`
    :py:meth:`lief.Binary.get_int_from_virtual_address`
    :cpp:func:`LIEF::Binary::get_int_from_virtual_address`

.. |lief-parse| lief-api:: lief.parse()

    :rust:method:`lief::Binary::parse [enum]`
    :rust:method:`lief::Binary::from [enum]`
    :py:func:`lief.parse`

.. Logging =====================================================================

.. |lief-logging-level| lief-api:: lief.logging.Level

    :rust:enum:`lief::logging::Level`
    :py:class:`lief.logging.Level`
    :cpp:enum:`LIEF::logging::Level`

.. ObjC ==========================================================================

.. |lief-objc-metadata| lief-api:: lief.ObjC.Metadata

    :rust:struct:`lief::objc::Metadata`
    :py:class:`lief.objc.Metadata`
    :cpp:class:`LIEF::objc::Metadata`

.. |lief-objc-metadata-to_decl| lief-api:: lief.ObjC.Metadata.to_decl()

    :rust:method:`lief::objc::Metadata::to_decl [struct]`
    :py:meth:`lief.objc.Metadata.to_decl`
    :cpp:func:`LIEF::objc::Metadata::to_decl`

.. |lief-objc-metadata-categories| lief-api:: lief.ObjC.Metadata.categories

    :rust:method:`lief::objc::Metadata::categories [struct]`
    :py:attr:`lief.objc.Metadata.categories`
    :cpp:func:`LIEF::objc::Metadata::categories`

.. |lief-objc-category| lief-api:: lief.ObjC.Category

    :rust:struct:`lief::objc::Category`
    :py:class:`lief.objc.Category`
    :cpp:class:`LIEF::objc::Category`

.. |lief-objc-method-address| lief-api:: lief.ObjC.Method.address()

    :rust:method:`lief::objc::Method::address [struct]`
    :py:attr:`lief.objc.Method.address`
    :cpp:func:`LIEF::objc::Method::address`

.. |lief-objc-metadata-to_decl_opt| lief-api:: lief.ObjC.Metadata.to_decl()

    :rust:method:`lief::objc::Metadata::to_decl_with_opt [struct]`
    :py:meth:`lief.objc.Metadata.to_decl`
    :cpp:func:`LIEF::objc::Metadata::to_decl`

.. |lief-objc-class-to_decl_opt| lief-api:: lief.ObjC.Class.to_decl()

    :rust:method:`lief::objc::Class::to_decl_with_opt [struct]`
    :py:meth:`lief.objc.Class.to_decl`
    :cpp:func:`LIEF::objc::Class::to_decl`

.. |lief-objc-proto-to_decl_opt| lief-api:: lief.ObjC.Protocol.to_decl()

    :rust:method:`lief::objc::Protocol::to_decl_with_opt [struct]`
    :py:meth:`lief.objc.Protocol.to_decl`
    :cpp:func:`LIEF::objc::Protocol::to_decl`

.. |lief-objc-declopt| lief-api:: lief.ObjC.DeclOpt

    :rust:struct:`lief::objc::DeclOpt`
    :py:class:`lief.objc.DeclOpt`
    :cpp:struct:`LIEF::objc::DeclOpt`

.. DebugInfo ===================================================================

.. |lief-debug-info-find_function_address| lief-api:: lief.DebugInfo.find_function_address()

    :rust:method:`lief::generic::DebugInfo::find_function_address [trait]`
    :py:meth:`lief.DebugInfo.find_function_address`
    :cpp:func:`LIEF::DebugInfo::find_function_address`

.. |lief-declopt| lief-api:: lief.DeclOpt

    :rust:struct:`lief::DeclOpt`
    :py:class:`lief.DeclOpt`
    :cpp:class:`LIEF::DeclOpt`

.. DWARF =======================================================================

.. |lief-dwarf-binary-debug-info| lief-api:: lief.Binary.debug_info()

    :rust:method:`lief::elf::Binary::debug_info [struct]`
    :py:attr:`lief.Binary.debug_info`
    :cpp:func:`LIEF::Binary::debug_info`

.. |lief-dwarf-function| lief-api:: lief.dwarf.Function

    :rust:struct:`lief::dwarf::Function`
    :py:class:`lief.dwarf.Function`
    :cpp:class:`LIEF::dwarf::Function`


.. |lief-dwarf-function-is-external| lief-api:: lief.dwarf.Function.is_external()

    :rust:method:`lief::dwarf::Function::is_external [struct]`
    :py:attr:`lief.dwarf.Function.is_external`
    :cpp:func:`LIEF::dwarf::Function::is_external`

.. |lief-dwarf-CompilationUnit| lief-api:: lief.dwarf.CompilationUnit

    :rust:struct:`lief::dwarf::CompilationUnit`
    :py:class:`lief.dwarf.CompilationUnit`
    :cpp:class:`LIEF::dwarf::CompilationUnit`

.. |lief-dwarf-cu-imported-functions| lief-api:: lief.dwarf.CompilationUnit.imported_functions()

    :rust:method:`lief::dwarf::CompilationUnit::imported_functions [struct]`
    :py:attr:`lief.dwarf.CompilationUnit.imported_functions`
    :cpp:func:`LIEF::dwarf::CompilationUnit::imported_functions`

.. |lief-dwarf-debug-info| lief-api:: lief.dwarf.DebugInfo

    :rust:struct:`lief::dwarf::DebugInfo`
    :py:class:`lief.dwarf.DebugInfo`
    :cpp:class:`LIEF::dwarf::DebugInfo`

.. |lief-dwarf-load| lief-api:: lief.dwarf.load()

    :rust:func:`lief::dwarf::load`
    :py:func:`lief.dwarf.load`
    :cpp:func:`LIEF::dwarf::load`

.. |lief-dwarf-function-instructions| lief-api:: lief.dwarf.Function.instructions()

    :rust:method:`lief::dwarf::Function::instructions [struct]`
    :cpp:func:`LIEF::dwarf::Function::instructions`
    :py:attr:`lief.dwarf.Function.instructions`

.. |lief-dwarf-editor| lief-api:: lief.dwarf.Editor

    :rust:struct:`lief::dwarf::Editor`
    :py:class:`lief.dwarf.Editor`
    :cpp:class:`LIEF::dwarf::Editor`

.. |lief-dwarf-editor-from_binary| lief-api:: lief.dwarf.Editor.from_binary()

    :rust:method:`lief::dwarf::Editor::from_binary [struct]`
    :cpp:func:`LIEF::dwarf::Editor::from_binary`
    :py:func:`lief.dwarf.Editor.from_binary`

.. |lief-dwarf-editor-CompilationUnit| lief-api:: lief.dwarf.editor.CompilationUnit

    :rust:struct:`lief::dwarf::editor::CompilationUnit`
    :py:class:`lief.dwarf.editor.CompilationUnit`
    :cpp:class:`LIEF::dwarf::editor::CompilationUnit`

.. |lief-dwarf-editor-Function| lief-api:: lief.dwarf.editor.Function

    :rust:struct:`lief::dwarf::editor::Function`
    :py:class:`lief.dwarf.editor.Function`
    :cpp:class:`LIEF::dwarf::editor::Function`

.. |lief-dwarf-editor-Variable| lief-api:: lief.dwarf.editor.Variable

    :rust:struct:`lief::dwarf::editor::Variable`
    :py:class:`lief.dwarf.editor.Variable`
    :cpp:class:`LIEF::dwarf::editor::Variable`

.. |lief-dwarf-editor-Parameter-set_location| lief-api:: lief.dwarf.editor.Function.Parameter.set_location()

    :rust:method:`lief::dwarf::editor::function::Parameter::set_location [struct]`
    :py:meth:`lief.dwarf.editor.Function.Parameter.set_location`
    :cpp:func:`LIEF::dwarf::editor::Function::Parameter::set_location`

.. |lief-dwarf-editor-Variable-set_location| lief-api:: lief.dwarf.editor.Variable.set_location()

    :rust:method:`lief::dwarf::editor::Variable::set_location [struct]`
    :py:meth:`lief.dwarf.editor.Variable.set_location`
    :cpp:func:`LIEF::dwarf::editor::Variable::set_location`

.. |lief-dwarf-editor-Type| lief-api:: lief.dwarf.editor.Type

    :rust:enum:`lief::dwarf::editor::Type`
    :py:class:`lief.dwarf.editor.Type`
    :cpp:class:`LIEF::dwarf::editor::Type`

.. |lief-dwarf-variable| lief-api:: lief.dwarf.Variable

    :rust:struct:`lief::dwarf::Variable`
    :py:class:`lief.dwarf.Variable`
    :cpp:class:`LIEF::dwarf::Variable`


.. |lief-dwarf-lexical-block| lief-api:: lief.dwarf.LexicalBlock

    :rust:struct:`lief::dwarf::LexicalBlock`
    :py:class:`lief.dwarf.LexicalBlock`
    :cpp:class:`LIEF::dwarf::LexicalBlock`

.. |lief-dwarf-function-description| lief-api:: lief.dwarf.Function.description()

    :rust:method:`lief::dwarf::Function::description [struct]`
    :cpp:func:`LIEF::dwarf::Function::description`
    :py:attr:`lief.dwarf.Function.description`

.. |lief-dwarf-variable-description| lief-api:: lief.dwarf.Variable.description()

    :rust:method:`lief::dwarf::Variable::description [struct]`
    :cpp:func:`LIEF::dwarf::Variable::description`
    :py:attr:`lief.dwarf.Variable.description`

.. |lief-dwarf-lexical-block-description| lief-api:: lief.dwarf.LexicalBlock.description()

    :rust:method:`lief::dwarf::LexicalBlock::description [struct]`
    :cpp:func:`LIEF::dwarf::LexicalBlock::description`
    :py:attr:`lief.dwarf.LexicalBlock.description`

.. |lief-dwarf-editor-CompilationUnit-create_const_type| lief-api:: lief.dwarf.editor.CompilationUnit.create_const_type()

    :rust:method:`lief::dwarf::editor::CompilationUnit::create_const_type [struct]`
    :cpp:func:`LIEF::dwarf::editor::CompilationUnit::create_const_type`
    :py:meth:`lief.dwarf.editor.CompilationUnit.create_const_type`

.. |lief-dwarf-editor-CompilationUnit-create_volatile_type| lief-api:: lief.dwarf.editor.CompilationUnit.create_volatile_type()

    :rust:method:`lief::dwarf::editor::CompilationUnit::create_volatile_type [struct]`
    :cpp:func:`LIEF::dwarf::editor::CompilationUnit::create_volatile_type`
    :py:meth:`lief.dwarf.editor.CompilationUnit.create_volatile_type`

.. |lief-dwarf-editor-Function-lexical-block| lief-api:: lief.dwarf.editor.Function.LexicalBlock

    :rust:struct:`lief::dwarf::editor::function::LexicalBlock`
    :py:class:`lief.dwarf.editor.Function.LexicalBlock`
    :cpp:class:`LIEF::dwarf::editor::Function::LexicalBlock`

.. |lief-dwarf-types-Enum-entries| lief-api:: lief.dwarf.types.Enum.entries()

    :rust:method:`lief::dwarf::types::Enum::entries [struct]`
    :cpp:func:`LIEF::dwarf::types::Enum::entries`
    :py:attr:`lief.dwarf.types.Enum.entries`

.. |lief-dwarf-function-to_decl| lief-api:: lief.dwarf.Function.to_decl()

    :rust:method:`lief::dwarf::Function::to_decl [struct]`
    :rust:method:`lief::dwarf::Function::to_decl_with_opt [struct]`
    :py:meth:`lief.dwarf.Function.to_decl`
    :cpp:func:`LIEF::dwarf::Function::to_decl`

.. |lief-dwarf-variable-to_decl| lief-api:: lief.dwarf.Variable.to_decl()

    :rust:method:`lief::dwarf::Variable::to_decl [struct]`
    :rust:method:`lief::dwarf::Variable::to_decl_with_opt [struct]`
    :py:meth:`lief.dwarf.Variable.to_decl`
    :cpp:func:`LIEF::dwarf::Variable::to_decl`

.. |lief-dwarf-type-to_decl| lief-api:: lief.dwarf.Type.to_decl()

    :rust:method:`lief::dwarf::Type::to_decl [enum]`
    :rust:method:`lief::dwarf::Type::to_decl_with_opt [enum]`
    :py:meth:`lief.dwarf.Type.to_decl`
    :cpp:func:`LIEF::dwarf::Type::to_decl`

.. |lief-dwarf-cu-to_decl| lief-api:: lief.dwarf.CompilationUnit.to_decl()

    :rust:method:`lief::dwarf::CompilationUnit::to_decl [struct]`
    :rust:method:`lief::dwarf::CompilationUnit::to_decl_with_opt [struct]`
    :py:meth:`lief.dwarf.CompilationUnit.to_decl`
    :cpp:func:`LIEF::dwarf::CompilationUnit::to_decl`

.. PDB =========================================================================

.. |lief-pdb-binary-debug-info| lief-api:: lief.Binary.debug_info()

    :rust:method:`lief::pe::Binary::debug_info [struct]`
    :py:attr:`lief.Binary.debug_info`
    :cpp:func:`LIEF::Binary::debug_info`

.. |lief-pdb-debug-info| lief-api:: lief.pdb.DebugInfo

    :rust:struct:`lief::pdb::DebugInfo`
    :py:class:`lief.pdb.DebugInfo`
    :cpp:class:`LIEF::pdb::DebugInfo`

.. |lief-pdb-load| lief-api:: lief.pdb.load()

    :rust:func:`lief::pdb::load`
    :py:func:`lief.pdb.load`
    :cpp:func:`LIEF::pdb::load`

.. |lief-pdb-buildmetadata| lief-api:: lief.pdb.BuildMetadata

    :rust:struct:`lief::pdb::BuildMetadata`
    :py:class:`lief.pdb.BuildMetadata`
    :cpp:class:`LIEF::pdb::BuildMetadata`

.. |lief-pdb-CompilationUnit| lief-api:: lief.pdb.CompilationUnit

    :rust:struct:`lief::pdb::CompilationUnit`
    :py:class:`lief.pdb.CompilationUnit`
    :cpp:class:`LIEF::pdb::CompilationUnit`

.. |lief-pdb-compilationunit-buildmetadata| lief-api:: lief.pdb.CompilationUnit.build_metadata()

    :rust:method:`lief::pdb::CompilationUnit::build_metadata [struct]`
    :py:attr:`lief.pdb.CompilationUnit.build_metadata`
    :cpp:func:`LIEF::pdb::CompilationUnit::build_metadata`

.. |lief-pdb-is_pdb| lief-api:: lief.pdb.is_pdb

    :rust:func:`lief::pdb::is_pdb`
    :py:meth:`lief.is_pdb`
    :cpp:func:`bool LIEF::pdb::is_pdb(std::string_view)`

.. |lief-pdb-types-Enum| lief-api:: lief.pdb.types.Enum

    :rust:struct:`lief::pdb::types::Enum`
    :py:class:`lief.pdb.types.Enum`
    :cpp:class:`LIEF::pdb::types::Enum`

.. |lief-pdb-types-Function| lief-api:: lief.pdb.types.Function

    :rust:struct:`lief::pdb::types::Function`
    :py:class:`lief.pdb.types.Function`
    :cpp:class:`LIEF::pdb::types::Function`

.. |lief-pdb-types-Array| lief-api:: lief.pdb.types.Array

    :rust:struct:`lief::pdb::types::Array`
    :py:class:`lief.pdb.types.Array`
    :cpp:class:`LIEF::pdb::types::Array`

.. |lief-pdb-types-Simple| lief-api:: lief.pdb.types.Simple

    :rust:struct:`lief::pdb::types::Simple`
    :py:class:`lief.pdb.types.Simple`
    :cpp:class:`LIEF::pdb::types::Simple`

.. |lief-pdb-types-Method| lief-api:: lief.pdb.types.Method

    :rust:struct:`lief::pdb::types::Method`
    :py:class:`lief.pdb.types.Method`
    :cpp:class:`LIEF::pdb::types::Method`

.. |lief-pdb-type-to_decl| lief-api:: lief.pdb.Type.to_decl()

    :rust:method:`lief::pdb::Type::to_decl [enum]`
    :rust:method:`lief::pdb::Type::to_decl_with_opt [enum]`
    :py:meth:`lief.pdb.Type.to_decl`
    :cpp:func:`LIEF::pdb::Type::to_decl`

.. |lief-pdb-Function| lief-api:: lief.pdb.Function

    :rust:struct:`lief::pdb::Function`
    :py:class:`lief.pdb.Function`
    :cpp:class:`LIEF::pdb::Function`

.. |lief-pdb-function-to_decl| lief-api:: lief.pdb.Function.to_decl()

    :rust:method:`lief::pdb::Function::to_decl [struct]`
    :rust:method:`lief::pdb::Function::to_decl_with_opt [struct]`
    :py:meth:`lief.pdb.Function.to_decl`
    :cpp:func:`LIEF::pdb::Function::to_decl`

.. |lief-pdb-cu-to_decl| lief-api:: lief.pdb.CompilationUnit.to_decl()

    :rust:method:`lief::pdb::CompilationUnit::to_decl [struct]`
    :rust:method:`lief::pdb::CompilationUnit::to_decl_with_opt [struct]`
    :py:meth:`lief.pdb.CompilationUnit.to_decl`
    :cpp:func:`LIEF::pdb::CompilationUnit::to_decl`

.. PE ==========================================================================

.. |lief-pe-parser-config| lief-api:: lief.PE.ParserConfig

    :rust:struct:`lief::pe::ParserConfig`
    :py:class:`lief.PE.ParserConfig`
    :cpp:class:`LIEF::PE::ParserConfig`

.. |lief-pe-parser-config-parse_exceptions| lief-api:: lief.PE.ParserConfig.parse_exceptions

    :rust:member:`lief::pe::ParserConfig::parse_exceptions [struct]`
    :py:attr:`lief.PE.ParserConfig.parse_exceptions`
    :cpp:member:`LIEF::PE::ParserConfig::parse_exceptions`

.. |lief-pe-parser-config-parse_arm64x_binary| lief-api:: lief.PE.ParserConfig.parse_arm64x_binary

    :rust:member:`lief::pe::ParserConfig::parse_arm64x_binary [struct]`
    :py:attr:`lief.PE.ParserConfig.parse_arm64x_binary`
    :cpp:member:`LIEF::PE::ParserConfig::parse_arm64x_binary`

.. |lief-pe-builder| lief-api:: lief.PE.Builder

    :py:class:`lief.PE.Builder`
    :cpp:class:`LIEF::PE::Builder`

.. |lief-pe-parse| lief-api:: lief.PE.parse()

    :rust:method:`lief::pe::Binary::parse [struct]`
    :py:func:`lief.PE.parse`
    :cpp:func:`LIEF::PE::Parser::parse`

.. |lief-pe-parse_from_dump| lief-api:: lief.PE.parse_from_dump()

    :rust:method:`lief::pe::Binary::parse_from_dump [struct]`
    :py:func:`lief.PE.parse_from_dump`
    :cpp:func:`LIEF::PE::Parser::parse_from_dump`

.. |lief-pe-binary| lief-api:: lief.PE.Binary

    :rust:struct:`lief::pe::Binary`
    :py:class:`lief.PE.Binary`
    :cpp:class:`LIEF::PE::Binary`

.. |lief-pe-binary-offset_to_rva| lief-api:: lief.PE.Binary.offset_to_rva()

    :rust:method:`lief::pe::Binary::offset_to_rva [struct]`
    :py:meth:`lief.PE.Binary.offset_to_rva`
    :cpp:func:`LIEF::PE::Binary::offset_to_rva`

.. |lief-pe-binary-rva_to_offset| lief-api:: lief.PE.Binary.rva_to_offset()

    :rust:method:`lief::pe::Binary::rva_to_offset [struct]`
    :py:meth:`lief.PE.Binary.rva_to_offset`
    :cpp:func:`LIEF::PE::Binary::rva_to_offset`

.. |lief-pe-binary-va_to_offset| lief-api:: lief.PE.Binary.va_to_offset()

    :rust:method:`lief::pe::Binary::va_to_offset [struct]`
    :py:meth:`lief.PE.Binary.va_to_offset`
    :cpp:func:`LIEF::PE::Binary::va_to_offset`

.. |lief-pe-tls| lief-api:: lief.PE.TLS

    :rust:struct:`lief::pe::TLS`
    :py:class:`lief.PE.TLS`
    :cpp:class:`LIEF::PE::TLS`

.. |lief-pe-binary-exceptions| lief-api:: lief.PE.Binary

    :rust:method:`lief::pe::Binary::exceptions [struct]`
    :py:attr:`lief.PE.Binary.exceptions`
    :cpp:func:`LIEF::PE::Binary::exceptions`

.. |lief-pe-loadconfig| lief-api:: lief.PE.LoadConfiguration

    :rust:struct:`lief::pe::LoadConfiguration`
    :py:class:`lief.PE.LoadConfiguration`
    :cpp:class:`LIEF::PE::LoadConfiguration`

.. |lief-pe-chpe_metadata| lief-api:: lief.PE.CHPEMetadata

    :rust:enum:`lief::pe::CHPEMetadata`
    :py:class:`lief.PE.CHPEMetadata`
    :cpp:class:`LIEF::PE::CHPEMetadata`

.. |lief-pe-chpe_metadata-arm64| lief-api:: lief.PE.CHPEMetadataARM64

    :rust:struct:`lief::pe::chpe_metadata_arm64::CHPEMetadata`
    :py:class:`lief.PE.CHPEMetadataARM64`
    :cpp:class:`LIEF::PE::CHPEMetadataARM64`

.. |lief-pe-dynamic-relocation| lief-api:: lief.PE.DynamicRelocation

    :rust:enum:`lief::pe::DynamicRelocation`
    :py:class:`lief.PE.DynamicRelocation`
    :cpp:class:`LIEF::PE::DynamicRelocation`

.. |lief-pe-enclave-configuration| lief-api:: lief.PE.EnclaveConfiguration

    :rust:struct:`lief::pe::EnclaveConfiguration`
    :py:class:`lief.PE.EnclaveConfiguration`
    :cpp:class:`LIEF::PE::EnclaveConfiguration`

.. |lief-pe-volatile-metadata| lief-api:: lief.PE.VolatileMetadata

    :rust:struct:`lief::pe::VolatileMetadata`
    :py:class:`lief.PE.VolatileMetadata`
    :cpp:class:`LIEF::PE::VolatileMetadata`


.. |lief-pe-exceptioninfo| lief-api:: lief.PE.ExceptionInfo

    :rust:enum:`lief::pe::exception::RuntimeExceptionFunction`
    :py:class:`lief.PE.ExceptionInfo`
    :cpp:class:`LIEF::PE::ExceptionInfo`

.. |lief-pe-section-coff_string| lief-api:: lief.PE.Section.coff_string

    :rust:method:`lief::pe::Section::coff_string [struct]`
    :py:attr:`lief.PE.Section.coff_string`
    :cpp:func:`LIEF::PE::Section::coff_string`

.. |lief-pe-codeviewpdb-filename| lief-api:: lief.PE.CodeViewPDB.filename()

    :rust:method:`lief::pe::debug::CodeViewPDB::filename [struct]`
    :py:attr:`lief.PE.CodeViewPDB.filename`
    :cpp:func:`LIEF::PE::CodeViewPDB::filename`

.. |lief-pe-delayimportentry-demangled_name| lief-api:: lief.PE.DelayImportEntry.demangled_name()

    :rust:method:`lief::pe::delay_import::DelayImportEntry::demangled_name [struct]`
    :py:attr:`lief.PE.DelayImportEntry.demangled_name`
    :cpp:func:`LIEF::PE::DelayImportEntry::demangled_name`

.. |lief-pe-importentry-demangled_name| lief-api:: lief.PE.ImportEntry.demangled_name()

    :rust:method:`lief::pe::import::ImportEntry::demangled_name [struct]`
    :py:attr:`lief.PE.ImportEntry.demangled_name`
    :cpp:func:`LIEF::PE::ImportEntry::demangled_name`

.. |lief-pe-exportentry-demangled_name| lief-api:: lief.PE.ExportEntry.demangled_name()

    :rust:method:`lief::pe::export::Entry::demangled_name [struct]`
    :py:attr:`lief.PE.ExportEntry.demangled_name`
    :cpp:func:`LIEF::PE::ExportEntry::demangled_name`

.. |lief-pe-export-entry| lief-api:: lief.PE.ExportEntry

    :rust:struct:`lief::pe::export::Entry`
    :py:class:`lief.PE.ExportEntry`
    :cpp:class:`LIEF::PE::ExportEntry`

.. |lief-pe-binary-write| lief-api:: lief.PE.Binary.write()

    :rust:method:`lief::pe::Binary::write [struct]`
    :py:meth:`lief.PE.Binary.write`
    :cpp:func:`LIEF::PE::Binary::write`

.. |lief-macho-binary-virtual_address_to_offset| lief-api:: lief.MachO.Binary.virtual_address_to_offset()

    :rust:method:`lief::macho::Binary::virtual_address_to_offset [struct]`
    :py:meth:`lief.MachO.Binary.virtual_address_to_offset`
    :cpp:func:`LIEF::MachO::Binary::virtual_address_to_offset`

.. |lief-macho-segmentcommand-add_section| lief-api:: lief.MachO.SegmentCommand.add_section()

    :py:meth:`lief.MachO.SegmentCommand.add_section`
    :cpp:func:`LIEF::MachO::SegmentCommand::add_section`

.. |lief-pe-binary-write_to_bytes| lief-api:: lief.PE.Binary.write_to_bytes()

    :rust:method:`lief::pe::Binary::write_to_bytes [struct]`
    :rust:method:`lief::pe::Binary::write_to_bytes_with_config [struct]`
    :py:meth:`lief.PE.Binary.write_to_bytes`
    :cpp:func:`std::unique_ptr<Builder> LIEF::PE::Binary::write(std::ostream &)`
    :cpp:func:`std::unique_ptr<Builder> LIEF::PE::Binary::write(std::ostream &, const Builder::config_t &)`

.. |lief-pe-binary-signatures| lief-api:: lief.PE.Binary.signatures()

    :rust:method:`lief::pe::Binary::signatures [struct]`
    :py:attr:`lief.PE.Binary.signatures`
    :cpp:func:`LIEF::PE::Binary::signatures`

.. |lief-pe-binary-is_arm64ec| lief-api:: lief.PE.Binary.is_arm64ec()

    :rust:method:`lief::pe::Binary::is_arm64ec [struct]`
    :py:attr:`lief.PE.Binary.is_arm64ec`
    :cpp:func:`LIEF::PE::Binary::is_arm64ec`

.. |lief-pe-binary-is_arm64x| lief-api:: lief.PE.Binary.is_arm64x()

    :rust:method:`lief::pe::Binary::is_arm64x [struct]`
    :py:attr:`lief.PE.Binary.is_arm64x`
    :cpp:func:`LIEF::PE::Binary::is_arm64x`

.. |lief-pe-binary-is_kernel_driver| lief-api:: lief.PE.Binary.is_kernel_driver()

    :rust:method:`lief::pe::Binary::is_kernel_driver [struct]`
    :py:attr:`lief.PE.Binary.is_kernel_driver`
    :cpp:func:`LIEF::PE::Binary::is_kernel_driver`

.. |lief-pe-binary-nested_pe_binary| lief-api:: lief.PE.Binary.nested_pe_binary()

    :rust:method:`lief::pe::Binary::nested_pe_binary [struct]`
    :py:attr:`lief.PE.Binary.nested_pe_binary`
    :cpp:func:`LIEF::PE::Binary::nested_pe_binary`

.. |lief-pe-signature| lief-api:: lief.PE.Signature

    :rust:struct:`lief::pe::Signature`
    :py:class:`lief.PE.Signature`
    :cpp:class:`LIEF::PE::Signature`

.. |lief-pe-signature-check| lief-api:: lief.PE.Signature.check()

    :rust:method:`lief::pe::Signature::check [struct]`
    :py:meth:`lief.PE.Signature.check`
    :cpp:func:`LIEF::PE::Signature::check`

.. |lief-pe-binary-verify_signature| lief-api:: lief.PE.Binary.verify_signature()

    :rust:method:`lief::pe::Binary::verify_signature [struct]`
    :py:meth:`lief.PE.Binary.verify_signature`
    :cpp:func:`LIEF::PE::Binary::verify_signature`

.. |lief-pe-datadirectory| lief-api:: lief.PE.DataDirectory

    :rust:struct:`lief::pe::DataDirectory`
    :py:class:`lief.PE.DataDirectory`
    :cpp:class:`LIEF::PE::DataDirectory`

.. |lief-pe-datadirectory-content| lief-api:: lief.PE.DataDirectory.content()

    :rust:method:`lief::pe::DataDirectory::content [struct]`
    :py:attr:`lief.PE.DataDirectory.content`
    :cpp:func:`LIEF::PE::DataDirectory::content`

.. |lief-pe-resource-node-parse| lief-api:: lief.PE.ResourceNode.parse()

    :rust:method:`lief::pe::ResourceNode::from_slice [enum]`
    :py:func:`lief.PE.ResourceNode.parse`
    :cpp:func:`LIEF::PE::ResourceNode::parse`

.. |lief-pe-binary-remove-import| lief-api:: lief.PE.Binary.remove_import()

    :rust:method:`lief::pe::Binary::remove_import [struct]`
    :py:func:`lief.PE.Binary.remove_import`
    :cpp:func:`LIEF::PE::Binary::remove_import`

.. |lief-pe-binary-remove-all-import| lief-api:: lief.PE.Binary.remove_all_imports()

    :rust:method:`lief::pe::Binary::remove_all_imports [struct]`
    :py:func:`lief.PE.Binary.remove_all_imports`
    :cpp:func:`LIEF::PE::Binary::remove_all_imports`

.. |lief-pe-binary-add-import| lief-api:: lief.PE.Binary.add_import()

    :rust:method:`lief::pe::Binary::add_import [struct]`
    :rust:method:`lief::pe::Binary::add_import_at_pos [struct]`
    :py:func:`lief.PE.Binary.add_import`
    :cpp:func:`LIEF::PE::Binary::add_import`

.. |lief-pe-import-add-entry| lief-api:: lief.PE.Import.add_entry()

    :rust:method:`lief::pe::import::Import::add_entry_by_name [struct]`
    :py:func:`lief.PE.Import.add_entry`
    :cpp:func:`LIEF::PE::Import::add_entry`

.. |lief-pe-import| lief-api:: lief.PE.Import

    :rust:struct:`lief::pe::import::Import`
    :py:class:`lief.PE.Import`
    :cpp:class:`LIEF::PE::Import`

.. |lief-pe-importentry| lief-api:: lief.PE.ImportEntry

    :rust:struct:`lief::pe::import::ImportEntry`
    :py:class:`lief.PE.ImportEntry`
    :cpp:class:`LIEF::PE::ImportEntry`

.. |lief-pe-importentry-iat-value| lief-api:: lief.PE.ImportEntry.iat_value

    :rust:method:`lief::pe::import::ImportEntry::iat_value [struct]`
    :py:attr:`lief.PE.ImportEntry.iat_value`
    :cpp:func:`LIEF::PE::ImportEntry::iat_value`

.. |lief-pe-importentry-ilt-value| lief-api:: lief.PE.ImportEntry.ilt_value

    :rust:method:`lief::pe::import::ImportEntry::ilt_value [struct]`
    :py:attr:`lief.PE.ImportEntry.ilt_value`
    :cpp:func:`LIEF::PE::ImportEntry::ilt_value`

.. |lief-pe-importentry-iat-address| lief-api:: lief.PE.ImportEntry.iat_address()

    :rust:method:`lief::pe::import::ImportEntry::iat_address [struct]`
    :py:attr:`lief.PE.ImportEntry.iat_address`
    :cpp:func:`LIEF::PE::ImportEntry::iat_address`

.. |lief-pe-builder-config-resolved_iat_cbk| lief-api:: lief.PE.Builder.config_t.resolved_iat_cbk

    :py:attr:`lief.PE.Builder.config_t.resolved_iat_cbk`
    :cpp:member:`LIEF::PE::Builder::config_t::resolved_iat_cbk`

.. |lief-pe-builder-config-imports| lief-api:: lief.PE.Builder.config_t.imports

    :rust:member:`lief::pe::builder::Config::imports [struct]`
    :py:attr:`lief.PE.Builder.config_t.imports`
    :cpp:member:`LIEF::PE::Builder::config_t::imports`

.. |lief-pe-builder-config-exports| lief-api:: lief.PE.Builder.config_t.exports

    :rust:member:`lief::pe::builder::Config::exports [struct]`
    :py:attr:`lief.PE.Builder.config_t.exports`
    :cpp:member:`LIEF::PE::Builder::config_t::exports`

.. |lief-pe-builder-config-export_section| lief-api:: lief.PE.Builder.config_t.export_section

    :rust:member:`lief::pe::builder::Config::export_section [struct]`
    :py:attr:`lief.PE.Builder.config_t.export_section`
    :cpp:member:`LIEF::PE::Builder::config_t::export_section`

.. |lief-pe-builder-config| lief-api:: lief.PE.Builder.config_t

    :rust:struct:`lief::pe::::builder::Config`
    :py:class:`lief.PE.Builder.config_t`
    :cpp:class:`LIEF::PE::Builder::config_t`

.. |lief-pe-import-remove-entry| lief-api:: lief.PE.Import.remove_entry

    :rust:method:`lief::pe::import::Import::remove_entry_by_name [struct]`
    :rust:method:`lief::pe::import::Import::remove_entry_by_ordinal [struct]`
    :py:func:`lief.PE.Import.remove_entry`
    :cpp:func:`LIEF::PE::Import::remove_entry`

.. |lief-pe-resource-manager| lief-api:: lief.PE.ResourcesManager

    :rust:struct:`lief::pe::resources::Manager`
    :py:class:`lief.PE.ResourcesManager`
    :cpp:class:`LIEF::PE::ResourcesManager`

.. |lief-pe-resourcestringtable| lief-api:: lief.PE.ResourceStringTable

    :py:class:`lief.PE.ResourceStringTable`
    :cpp:class:`LIEF::PE::ResourceStringTable`


.. |lief-pe-resource-node| lief-api:: lief.PE.ResourceNode

    :rust:enum:`lief::pe::resources::Node`
    :py:class:`lief.PE.ResourceNode`
    :cpp:class:`LIEF::PE::ResourceNode`

.. |lief-pe-resource-node-add-child| lief-api:: lief.PE.ResourceNode.add_child()

    :rust:method:`lief::pe::resources::NodeBase::add_child [trait]`
    :py:meth:`lief.PE.ResourceNode.add_child`
    :cpp:func:`LIEF::PE::ResourceNode::add_child`

.. |lief-pe-resource-node-remove-child| lief-api:: lief.PE.ResourceNode.delete_child()

    :rust:method:`lief::pe::resources::NodeBase::delete_child [trait]`
    :py:meth:`lief.PE.ResourceNode.delete_child`
    :cpp:func:`LIEF::PE::ResourceNode::delete_child`

.. |lief-pe-binary-resources| lief-api:: lief.PE.Binary.resources()

    :rust:method:`lief::pe::Binary::resources [struct]`
    :py:attr:`lief.PE.Binary.resources`
    :cpp:func:`LIEF::PE::Binary::resources`

.. |lief-pe-binary-set_resources| lief-api:: lief.PE.Binary.set_resources()

    :rust:method:`lief::pe::Binary::set_resources [struct]`
    :py:func:`lief.PE.Binary.set_resources`
    :cpp:func:`LIEF::PE::Binary::set_resources`

.. |lief-pe-debug| lief-api:: lief.PE.Debug

    :rust:enum:`lief::pe::debug::Entries`
    :py:class:`lief.PE.Debug`
    :cpp:class:`LIEF::PE::Debug`

.. |lief-pe-codeviewpdb| lief-api:: lief.PE.CodeViewPDB

    :rust:struct:`lief::pe::debug::CodeViewPDB`
    :py:class:`lief.PE.CodeViewPDB`
    :cpp:class:`LIEF::PE::CodeViewPDB`

.. |lief-pe-binary-clear-debug| lief-api:: lief.PE.Binary.clear_debug

    :rust:method:`lief::pe::Binary::clear_debug [struct]`
    :py:func:`lief.PE.Binary.clear_debug`
    :cpp:func:`LIEF::PE::Binary::clear_debug`

.. |lief-pe-binary-remove-debug| lief-api:: lief.PE.Binary.remove_debug

    :rust:method:`lief::pe::Binary::remove_debug [struct]`
    :py:func:`lief.PE.Binary.remove_debug`
    :cpp:func:`LIEF::PE::Binary::remove_debug`


.. |lief-pe-binary-add-debug-info| lief-api:: lief.PE.Binary.add_debug_info

    :rust:method:`lief::pe::Binary::add_debug_info [struct]`
    :py:func:`lief.PE.Binary.add_debug_info`
    :cpp:func:`LIEF::PE::Binary::add_debug_info`

.. |lief-pe-vcfeature| lief-api:: lief.PE.VCFeature

    :rust:struct:`lief::pe::debug::VCFeature`
    :py:class:`lief.PE.VCFeature`
    :cpp:class:`LIEF::PE::VCFeature`

.. |lief-pe-fpo| lief-api:: lief.PE.FPO

    :rust:struct:`lief::pe::debug::FPO`
    :py:class:`lief.PE.FPO`
    :cpp:class:`LIEF::PE::FPO`

.. |lief-pe-exdllcharacteristics| lief-api:: lief.PE.ExDllCharacteristics

    :rust:struct:`lief::pe::debug::ExDllCharacteristics`
    :py:class:`lief.PE.ExDllCharacteristics`
    :cpp:class:`LIEF::PE::ExDllCharacteristics`

.. |lief-pe-pdbchecksum| lief-api:: lief.PE.PDBChecksum

    :rust:struct:`lief::pe::debug::PDBChecksum`
    :py:class:`lief.PE.PDBChecksum`
    :cpp:class:`LIEF::PE::PDBChecksum`

.. Abstract ====================================================================

.. |lief-abstract-binary| lief-api:: lief.abstract.Binary

    :rust:trait:`lief::generic::Binary`
    :py:class:`lief.Binary`
    :cpp:class:`LIEF::Binary`

.. |lief-binary-offset_to_virtual_address| lief-api:: lief.Binary.offset_to_virtual_address()

    :rust:method:`lief::generic::Binary::offset_to_virtual_address [trait]`
    :py:meth:`lief.Binary.offset_to_virtual_address`
    :cpp:func:`LIEF::Binary::offset_to_virtual_address`

.. |lief-abstract-parse| lief-api:: lief.abstract.parse

    :py:func:`lief.parse`
    :cpp:func:`LIEF::Parser::parse`

.. |lief-header-architectures| lief-api:: lief.Header.ARCHITECTURES

    :py:class:`lief.Header.ARCHITECTURES`
    :cpp:enum:`LIEF::Header::ARCHITECTURES`

.. |lief-header-modes| lief-api:: lief.Header.MODES

    :py:class:`lief.Header.MODES`
    :cpp:enum:`LIEF::Header::MODES`

.. |lief-header-object-types| lief-api:: lief.Header.OBJECT_TYPES

    :py:class:`lief.Header.OBJECT_TYPES`
    :cpp:enum:`LIEF::Header::OBJECT_TYPES`

.. |lief-header-endianness| lief-api:: lief.Header.ENDIANNESS

    :py:class:`lief.Header.ENDIANNESS`
    :cpp:enum:`LIEF::Header::ENDIANNESS`

.. |lief-abstract-binary-page_size| lief-api:: lief.abstract.Binary.page_size()

    :rust:method:`lief::generic::Binary::page_size [trait]`
    :py:attr:`lief.Binary.page_size`
    :cpp:func:`LIEF::Binary::page_size`

.. |lief-abstract-binary-load_debug_info| lief-api:: lief.abstract.Binary.load_debug_info()

    :rust:method:`lief::generic::Binary::load_debug_info [trait]`
    :py:meth:`lief.Binary.load_debug_info`
    :cpp:func:`LIEF::Binary::load_debug_info`

.. |lief-abstract-binary-patch_address| lief-api:: lief.abstract.Binary.patch_address()

    :rust:method:`lief::generic::Binary::patch_address [trait]`
    :py:meth:`lief.Binary.patch_address`
    :cpp:func:`LIEF::Binary::patch_address`

.. |lief-abstract-binary-get_content_from_virtual_address| lief-api:: lief.abstract.Binary.get_content_from_virtual_address()

    :py:meth:`lief.Binary.get_content_from_virtual_address`
    :cpp:func:`LIEF::Binary::get_content_from_virtual_address`

.. |lief-abstract-section-search| lief-api:: lief.abstract.Section.search()

    :py:meth:`lief.Section.search`
    :cpp:func:`LIEF::Section::search`

.. ELF =========================================================================

.. |lief-elf-symbol| lief-api:: lief.ELF.Symbol

    :rust:struct:`lief::elf::Symbol`
    :py:class:`lief.ELF.Symbol`
    :cpp:class:`LIEF::ELF::Symbol`

.. |lief-elf-symbol-demangled_name| lief-api:: lief.ELF.Symbol.demangled_name()

    :rust:method:`lief::elf::Symbol::demangled_name [struct]`
    :py:attr:`lief.ELF.Symbol.demangled_name`
    :cpp:func:`LIEF::ELF::Symbol::demangled_name`

.. |lief-elf-symbol-version-version| lief-api:: lief.ELF.SymbolVersion.version

    :rust:method:`lief::elf::SymbolVersion::version [struct]`
    :py:attr:`lief.ELF.SymbolVersion.version`
    :cpp:func:`LIEF::ELF::SymbolVersion::version`

.. |lief-elf-symbol-version-is_local| lief-api:: lief.ELF.SymbolVersion.is_local

    :rust:method:`lief::elf::SymbolVersion::is_local [struct]`
    :py:attr:`lief.ELF.SymbolVersion.is_local`
    :cpp:func:`LIEF::ELF::SymbolVersion::is_local`

.. |lief-elf-symbol-version-is_global| lief-api:: lief.ELF.SymbolVersion.is_global

    :rust:method:`lief::elf::SymbolVersion::is_global [struct]`
    :py:attr:`lief.ELF.SymbolVersion.is_global`
    :cpp:func:`LIEF::ELF::SymbolVersion::is_global`

.. |lief-elf-symbol-version-is_hidden| lief-api:: lief.ELF.SymbolVersion.is_hidden

    :rust:method:`lief::elf::SymbolVersion::is_hidden [struct]`
    :py:attr:`lief.ELF.SymbolVersion.is_hidden`
    :cpp:func:`LIEF::ELF::SymbolVersion::is_hidden`

.. |lief-elf-symbol-version-set_hidden| lief-api:: lief.ELF.SymbolVersion.set_hidden()

    :rust:method:`lief::elf::SymbolVersion::set_hidden [struct]`
    :py:attr:`lief.ELF.SymbolVersion.is_hidden`
    :cpp:func:`LIEF::ELF::SymbolVersion::set_hidden`

.. |lief-elf-parse| lief-api:: lief.ELF.parse()

    :rust:method:`lief::elf::Binary::parse [struct]`
    :py:func:`lief.ELF.parse`
    :cpp:func:`LIEF::ELF::Parser::parse`

.. |lief-elf-parse_from_dump| lief-api:: lief.ELF.parse_from_dump()

    :rust:method:`lief::elf::Binary::parse_from_dump [struct]`
    :py:func:`lief.ELF.parse_from_dump`
    :cpp:func:`LIEF::ELF::Parser::parse_from_dump`

.. |lief-elf-parser-config| lief-api:: lief.ELF.ParserConfig

    :py:class:`lief.ELF.ParserConfig`
    :cpp:class:`LIEF::ELF::ParserConfig`

.. |lief-elf-builder-config| lief-api:: lief.ELF.Builder.config_t

    :py:class:`lief.ELF.Builder.config_t`
    :cpp:struct:`LIEF::ELF::Builder::config_t`

.. |lief-elf-binary| lief-api:: lief.ELF.Binary

    :rust:struct:`lief::elf::Binary`
    :py:class:`lief.ELF.Binary`
    :cpp:class:`LIEF::ELF::Binary`

.. |lief-elf-binary-target-android| lief-api:: lief.ELF.Binary.is_targeting_android

    :rust:method:`lief::elf::Binary::is_targeting_android [struct]`
    :py:attr:`lief.ELF.Binary.is_targeting_android`
    :cpp:func:`LIEF::ELF::Binary::is_targeting_android`

.. |lief-elf-binary-required_glibc_version| lief-api:: lief.ELF.Binary.required_glibc_version

    :rust:method:`lief::elf::Binary::required_glibc_version [struct]`
    :py:attr:`lief.ELF.Binary.required_glibc_version`
    :cpp:func:`LIEF::ELF::Binary::required_glibc_version`

.. |lief-elf-binary-add_library_at| lief-api:: lief.ELF.Binary.add_library_at()

    :rust:method:`lief::elf::Binary::add_library_at [struct]`
    :py:meth:`lief.ELF.Binary.add_library_at`
    :cpp:func:`LIEF::ELF::Binary::add_library_at`

.. |lief-elf-binary-add_library_before| lief-api:: lief.ELF.Binary.add_library_before()

    :rust:method:`lief::elf::Binary::add_library_before [struct]`
    :py:meth:`lief.ELF.Binary.add_library_before`
    :cpp:func:`LIEF::ELF::Binary::add_library_before`

.. |lief-elf-binary-write| lief-api:: lief.ELF.Binary.write()

    :rust:method:`lief::elf::Binary::write [struct]`
    :rust:method:`lief::elf::Binary::write_with_config [struct]`
    :py:meth:`lief.ELF.Binary.write`
    :cpp:func:`LIEF::ELF::Binary::write`

.. |lief-elf-binary-write_to_bytes| lief-api:: lief.ELF.Binary.write_to_bytes()

    :rust:method:`lief::elf::Binary::write_to_bytes [struct]`
    :rust:method:`lief::elf::Binary::write_to_bytes_with_config [struct]`
    :py:meth:`lief.ELF.Binary.write_to_bytes`
    :cpp:func:`std::unique_ptr<Builder> LIEF::ELF::Binary::write(std::ostream &)`
    :cpp:func:`std::unique_ptr<Builder> LIEF::ELF::Binary::write(std::ostream &, const Builder::config_t &)`

.. |lief-elf-binary-add| lief-api:: lief.ELF.Binary.add()

    :rust:method:`lief::elf::Binary::add_section [struct]`
    :rust:method:`lief::elf::Binary::add_segment [struct]`
    :py:func:`lief.ELF.Binary.add`
    :cpp:func:`LIEF::ELF::Binary::add`

.. |lief-elf-aarch64pauth| lief-api:: lief.ELF.AArch64PAuth

    :py:class:`lief.ELF.AArch64PAuth`
    :cpp:class:`LIEF::ELF::AArch64PAuth`

.. |lief-elf-relocation-resolve| lief-api:: lief.ELF.Relocation.resolve()

    :rust:method:`lief::elf::Relocation::resolve [struct]`
    :rust:method:`lief::elf::Relocation::resolve_with_base_address [struct]`
    :py:func:`lief.ELF.Relocation.resolve`
    :cpp:func:`LIEF::ELF::Relocation::resolve`

.. |lief-elf-relocation-r_info| lief-api:: lief.ELF.Relocation.r_info()

    :py:meth:`lief.ELF.Relocation.r_info`
    :cpp:func:`LIEF::ELF::Relocation::r_info`

.. |lief-elf-header-is_mips_n64| lief-api:: lief.ELF.Header.is_mips_n64

    :rust:method:`lief::elf::Header::is_mips_n64 [struct]`
    :py:attr:`lief.ELF.Header.is_mips_n64`
    :cpp:func:`LIEF::ELF::Header::is_mips_n64`

.. |lief-elf-header-identity| lief-api:: lief.ELF.Header.identity

    :rust:method:`lief::elf::Header::identity [struct]`
    :py:attr:`lief.ELF.Header.identity`
    :cpp:func:`LIEF::ELF::Header::identity`

.. |lief-elf-header-identity_abi_version| lief-api:: lief.ELF.Header.identity_abi_version

    :rust:method:`lief::elf::Header::identity_abi_version [struct]`
    :py:attr:`lief.ELF.Header.identity_abi_version`
    :cpp:func:`LIEF::ELF::Header::identity_abi_version`

.. |lief-elf-segment| lief-api:: lief.ELF.Segment

    :rust:struct:`lief::elf::Segment`
    :py:class:`lief.ELF.Segment`
    :cpp:class:`LIEF::ELF::Segment`

.. |lief-elf-section| lief-api:: lief.ELF.Section

    :rust:struct:`lief::elf::Section`
    :py:class:`lief.ELF.Section`
    :cpp:class:`LIEF::ELF::Section`

.. |lief-elf-parser-config-page_size| lief-api:: lief.ELF.ParserConfig.page_size

    :rust:member:`lief::elf::ParserConfig::page_size [struct]`
    :py:attr:`lief.ELF.ParserConfig.page_size`
    :cpp:member:`LIEF::ELF::ParserConfig::page_size`

.. |lief-elf-binary-remove-segment| lief-api:: lief.ELF.Binary.remove_segment()

    :rust:method:`lief::elf::Binary::remove_segment [struct]`
    :rust:method:`lief::elf::Binary::remove_segments_by_type [struct]`
    :py:meth:`lief.ELF.Binary.remove`
    :cpp:func:`void LIEF::ELF::Binary::remove(const Segment &, bool)`
    :cpp:func:`void LIEF::ELF::Binary::remove(Segment::TYPE, bool)`

.. |lief-elf-DynamicEntryRpath| lief-api:: lief.ELF.DynamicEntryRpath

    :rust:struct:`lief::elf::dynamic::Rpath`
    :py:class:`lief.ELF.DynamicEntryRpath`
    :cpp:class:`LIEF::ELF::DynamicEntryRpath`

.. |lief-elf-DynamicEntryRunPath| lief-api:: lief.ELF.DynamicEntryRunPath

    :rust:struct:`lief::elf::dynamic::RunPath`
    :py:class:`lief.ELF.DynamicEntryRunPath`
    :cpp:class:`LIEF::ELF::DynamicEntryRunPath`

.. |lief-elf-DynamicEntryRunPath-insert| lief-api:: lief.ELF.DynamicEntryRunPath.insert()

    :rust:method:`lief::elf::dynamic::RunPath::insert [struct]`
    :py:meth:`lief.ELF.DynamicEntryRunPath.insert`
    :cpp:func:`LIEF::ELF::DynamicEntryRunPath::insert`

.. Mach-O ======================================================================

.. |lief-macho-binary| lief-api:: lief.MachO.Binary

    :rust:struct:`lief::macho::Binary`
    :py:class:`lief.MachO.Binary`
    :cpp:class:`LIEF::MachO::Binary`

.. |lief-macho-binary-objc-metadata| lief-api:: lief.MachO.Binary.objc_metadata

    :rust:method:`lief::macho::Binary::objc_metadata [struct]`
    :py:attr:`lief.MachO.Binary.objc_metadata`
    :cpp:func:`LIEF::MachO::Binary::objc_metadata`

.. |lief-macho-binary-is-ios| lief-api:: lief.MachO.Binary.is_ios()

    :rust:method:`lief::macho::Binary::is_ios [struct]`
    :py:attr:`lief.MachO.Binary.is_ios`
    :cpp:func:`LIEF::MachO::Binary::is_ios`

.. |lief-macho-binary-is-macos| lief-api:: lief.MachO.Binary.is_macos()

    :rust:method:`lief::macho::Binary::is_macos [struct]`
    :py:attr:`lief.MachO.Binary.is_macos`
    :cpp:func:`LIEF::MachO::Binary::is_macos`

.. |lief-macho-binary-platform| lief-api:: lief.MachO.Binary.platform()

    :rust:method:`lief::macho::Binary::platform [struct]`
    :py:attr:`lief.MachO.Binary.platform`
    :cpp:func:`LIEF::MachO::Binary::platform`

.. |lief-macho-binary-symbol_stubs| lief-api:: lief.MachO.Binary.symbol_stubs()

    :rust:method:`lief::macho::Binary::symbol_stubs [struct]`
    :py:attr:`lief.MachO.Binary.symbol_stubs`
    :cpp:func:`LIEF::MachO::Binary::symbol_stubs`

.. |lief-macho-stub| lief-api:: lief.MachO.Stub

    :rust:struct:`lief::macho::Stub`
    :py:class:`lief.MachO.Stub`
    :cpp:class:`LIEF::MachO::Stub`

.. |lief-macho-threadlocalvariables| lief-api:: lief.MachO.ThreadLocalVariables

    :rust:struct:`lief::macho::ThreadLocalVariables`
    :py:class:`lief.MachO.ThreadLocalVariables`
    :cpp:class:`LIEF::MachO::ThreadLocalVariables`

.. |lief-macho-threadlocalvariables-thunk| lief-api:: lief.MachO.ThreadLocalVariables.Thunk

    :rust:struct:`lief::macho::thread_local_variables::Thunk`
    :py:class:`lief.MachO.ThreadLocalVariables.Thunk`
    :cpp:class:`LIEF::MachO::ThreadLocalVariables::Thunk`

.. |lief-macho-subclient| lief-api:: lief.MachO.SubClient

    :rust:struct:`lief::macho::commands::SubClient`
    :py:class:`lief.MachO.SubClient`
    :cpp:class:`LIEF::MachO::SubClient`

.. |lief-macho-routine| lief-api:: lief.MachO.Routine

    :rust:struct:`lief::macho::commands::Routine`
    :py:class:`lief.MachO.Routine`
    :cpp:class:`LIEF::MachO::Routine`

.. |lief-macho-dyldinfo| lief-api:: lief.MachO.DyldInfo

    :rust:struct:`lief::macho::commands::DyldInfo`
    :py:class:`lief.MachO.DyldInfo`
    :cpp:class:`LIEF::MachO::DyldInfo`

.. |lief-macho-chainedbindinginfo| lief-api:: lief.MachO.ChainedBindingInfo

    :rust:struct:`lief::macho::binding_info::Chained`
    :py:class:`lief.MachO.ChainedBindingInfo`
    :cpp:class:`LIEF::MachO::ChainedBindingInfo`

.. |lief-macho-indirectbindinginfo| lief-api:: lief.MachO.IndirectBindingInfo

    :rust:struct:`lief::macho::binding_info::Indirect`
    :py:class:`lief.MachO.IndirectBindingInfo`
    :cpp:class:`LIEF::MachO::IndirectBindingInfo`

.. |lief-macho-dynamicsymbolcommand| lief-api:: lief.MachO.DynamicSymbolCommand

    :rust:struct:`lief::macho::commands::DynamicSymbolCommand`
    :py:class:`lief.MachO.DynamicSymbolCommand`
    :cpp:class:`LIEF::MachO::DynamicSymbolCommand`

.. |lief-macho-binary-bindings| lief-api:: lief.MachO.Binary.bindings()

    :rust:method:`lief::macho::Binary::bindings [struct]`
    :py:attr:`lief.MachO.Binary.bindings`
    :cpp:func:`LIEF::MachO::Binary::bindings`

.. |lief-macho-binary-relocations| lief-api:: lief.MachO.Binary.relocations()

    :rust:method:`lief::macho::Binary::relocations [struct]`
    :py:attr:`lief.MachO.Binary.relocations`
    :cpp:func:`LIEF::MachO::Binary::relocations`

.. |lief-macho-symbol-demangled_name| lief-api:: lief.MachO.Symbol.demangled_name()

    :rust:method:`lief::macho::Symbol::demangled_name [struct]`
    :py:attr:`lief.MachO.Symbol.demangled_name`
    :cpp:func:`LIEF::MachO::Symbol::demangled_name`

.. |lief-macho-parse| lief-api:: lief.MachO.parse()

    :rust:method:`lief::macho::FatBinary::parse [struct]`
    :py:func:`lief.MachO.parse`
    :cpp:func:`LIEF::MachO::Parser::parse`

.. |lief-macho-parse_from_dump| lief-api:: lief.MachO.parse_from_dump()

    :rust:method:`lief::macho::FatBinary::parse_from_dump [struct]`
    :py:func:`lief.MachO.parse_from_dump`
    :cpp:func:`LIEF::MachO::Parser::parse_from_dump`

.. |lief-macho-fatbinary| lief-api:: lief.MachO.FatBinary

    :rust:struct:`lief::macho::FatBinary`
    :py:class:`lief.MachO.FatBinary`
    :cpp:class:`LIEF::MachO::FatBinary`

.. |lief-macho-binary-write| lief-api:: lief.MachO.Binary.write()

    :rust:method:`lief::macho::Binary::write [struct]`
    :rust:method:`lief::macho::Binary::write_with_config [struct]`
    :py:meth:`lief.MachO.Binary.write`
    :cpp:func:`LIEF::MachO::Binary::write`

.. |lief-macho-binary-write_to_bytes| lief-api:: lief.MachO.Binary.write_to_bytes()

    :rust:method:`lief::macho::Binary::write_to_bytes [struct]`
    :rust:method:`lief::macho::Binary::write_to_bytes_with_config [struct]`
    :py:meth:`lief.MachO.Binary.write_to_bytes`
    :cpp:func:`void LIEF::MachO::Binary::write(std::ostream &)`
    :cpp:func:`void LIEF::MachO::Binary::write(std::ostream &, Builder::config_t)`


.. |lief-macho-fatbinary-create| lief-api:: lief.MachO.FatBinary.create()

    :py:meth:`lief.MachO.FatBinary.create`
    :cpp:func:`LIEF::MachO::FatBinary::create`

.. |lief-macho-fatbinary-write| lief-api:: lief.MachO.FatBinary.write()

    :py:meth:`lief.MachO.FatBinary.write`
    :cpp:func:`LIEF::MachO::FatBinary::write`

.. |lief-macho-parser-config| lief-api:: lief.MachO.ParserConfig

    :py:class:`lief.MachO.ParserConfig`
    :cpp:class:`LIEF::MachO::ParserConfig`

.. |lief-macho-builder-config| lief-api:: lief.MachO.Builder.config_t

    :rust:struct:`lief::pe::builder::Config`
    :py:class:`lief.MachO.Builder.config_t`
    :cpp:class:`LIEF::MachO::Builder::config_t`

.. |lief-macho-atom-info| lief-api:: lief.MachO.AtomInfo

    :rust:struct:`lief::macho::commands::AtomInfo`
    :py:class:`lief.MachO.AtomInfo`
    :cpp:class:`LIEF::MachO::AtomInfo`

.. |lief-macho-encryptioninfo| lief-api:: lief.MachO.EncryptionInfo

    :rust:struct:`lief::macho::commands::EncryptionInfo`
    :py:class:`lief.MachO.EncryptionInfo`
    :cpp:class:`LIEF::MachO::EncryptionInfo`

.. |lief-macho-binary-find_library| lief-api:: lief.MachO.Binary.find_library()

    :rust:method:`lief::macho::Binary::find_library [struct]`
    :py:meth:`lief.MachO.Binary.find_library`
    :cpp:func:`LIEF::MachO::Binary::find_library`

.. |lief-macho-rpath| lief-api:: lief.MachO.RPathCommand

    :rust:struct:`lief::macho::commands::RPath`
    :py:class:`lief.MachO.RPathCommand`
    :cpp:class:`LIEF::MachO::RPathCommand`

.. |lief-macho-note-command| lief-api:: lief.MachO.Note

    :rust:struct:`lief::macho::commands::Note`
    :py:class:`lief.MachO.NoteCommand`
    :cpp:class:`LIEF::MachO::NoteCommand`

.. |lief-macho-function-variants-command| lief-api:: lief.MachO.FunctionVariants

    :rust:struct:`lief::macho::commands::FunctionVariants`
    :py:class:`lief.MachO.FunctionVariants`
    :cpp:class:`LIEF::MachO::FunctionVariants`

.. |lief-macho-function-variant-fixups-command| lief-api:: lief.MachO.FunctionVariantFixups

    :rust:struct:`lief::macho::commands::FunctionVariantFixups`
    :py:class:`lief.MachO.FunctionVariantFixups`
    :cpp:class:`LIEF::MachO::FunctionVariantFixups`

.. |lief-macho-lazy-load-dylib-info-command| lief-api:: lief.MachO.LazyLoadDylibInfo

    :rust:struct:`lief::macho::commands::LazyLoadDylibInfo`
    :py:class:`lief.MachO.LazyLoadDylibInfo`
    :cpp:class:`LIEF::MachO::LazyLoadDylibInfo`

.. dyld shared cache ===========================================================

.. |lief-dsc-load| lief-api:: lief.dsc.load()

    :rust:func:`lief::dsc::load_from_path`
    :rust:func:`lief::dsc::load_from_files`
    :py:func:`lief.dsc.load`
    :cpp:func:`LIEF::dsc::load`

.. |lief-dsc-dyldsharedcache| lief-api:: lief.dsc.DyldSharedCache

    :rust:struct:`lief::dsc::DyldSharedCache`
    :py:class:`lief.dsc.DyldSharedCache`
    :cpp:class:`LIEF::dsc::DyldSharedCache`

.. |lief-dsc-dyldsharedcache-disassemble| lief-api:: lief.dsc.DyldSharedCache.disassemble()

    :rust:method:`lief::dsc::DyldSharedCache::disassemble [struct]`
    :py:meth:`lief.dsc.DyldSharedCache.disassemble`
    :cpp:func:`LIEF::dsc::DyldSharedCache::disassemble`

.. |lief-dsc-dyldsharedcache-libraries| lief-api:: lief.dsc.DyldSharedCache.libraries()

    :rust:method:`lief::dsc::DyldSharedCache::libraries [struct]`
    :py:attr:`lief.dsc.DyldSharedCache.libraries`
    :cpp:func:`LIEF::dsc::DyldSharedCache::libraries`

.. |lief-dsc-dylib| lief-api:: lief.dsc.Dylib

    :rust:struct:`lief::dsc::Dylib`
    :py:class:`lief.dsc.Dylib`
    :cpp:class:`LIEF::dsc::Dylib`

.. |lief-dsc-dylib-eopt| lief-api:: lief.dsc.Dylib.extract_opt_t

    :rust:struct:`lief::dsc::dylib::ExtractOpt`
    :py:class:`lief.dsc.Dylib.extract_opt_t`
    :cpp:struct:`LIEF::dsc::Dylib::extract_opt_t`

.. |lief-dsc-dylib-eopt-fix_branches| lief-api:: lief.dsc.Dylib.extract_opt_t.fix_branches

    :rust:member:`lief::dsc::dylib::ExtractOpt::fix_branches [struct]`
    :py:attr:`lief.dsc.Dylib.extract_opt_t.fix_branches`
    :cpp:member:`LIEF::dsc::Dylib::extract_opt_t::fix_branches`

.. |lief-dsc-enable_cache| lief-api:: lief.dsc.enable_cache()

    :rust:func:`lief::dsc::enable_cache`
    :py:func:`lief.dsc.enable_cache`
    :cpp:func:`LIEF::dsc::enable_cache`

.. |lief-dsc-dylib-get| lief-api:: lief.dsc.Dylib.get()

    :rust:method:`lief::dsc::Dylib::get [struct]`
    :py:meth:`lief.dsc.Dylib.get`
    :cpp:func:`LIEF::dsc::Dylib::get`

.. |lief-dsc-dyldsharedcache-enable_caching| lief-api:: lief.dsc.DyldSharedCache.enable_caching

    :rust:method:`lief::dsc::DyldSharedCache::enable_caching [struct]`
    :py:meth:`lief.dsc.DyldSharedCache.enable_caching`
    :cpp:func:`LIEF::dsc::DyldSharedCache::enable_caching`

.. extended utils =============================================================

.. |lief-is-extended| lief-api:: lief.__extended__

    :rust:func:`lief::is_extended`
    :py:data:`lief._lief.__extended__`
    :cpp:func:`LIEF::is_extended`

.. |lief-extended-version-info| lief-api:: lief.extended_version_info()

    :rust:func:`lief::extended_version_info`
    :cpp:func:`LIEF::extended_version_info`

.. assembly ====================================================================

.. |lief-disassemble| lief-api:: lief.Binary.disassemble()

    :rust:method:`lief::generic::Binary::disassemble [trait]`
    :rust:method:`lief::generic::Binary::disassemble_symbol [trait]`
    :rust:method:`lief::generic::Binary::disassemble_address [trait]`
    :rust:method:`lief::generic::Binary::disassemble_slice [trait]`
    :cpp:func:`LIEF::Binary::disassemble`
    :py:meth:`lief.Binary.disassemble`
    :py:meth:`lief.Binary.disassemble_from_bytes`

.. |lief-assemble| lief-api:: lief.Binary.assemble()

    :rust:method:`lief::generic::Binary::assemble [trait]`
    :cpp:func:`LIEF::Binary::assemble`
    :py:meth:`lief.Binary.assemble`

.. |lief-asm-instruction| lief-api:: lief.assembly.Instruction

    :rust:enum:`lief::assembly::Instructions`
    :cpp:class:`LIEF::assembly::Instruction`
    :py:class:`lief.assembly.Instruction`

.. |lief-asm-instruction-as| lief-api:: LIEF::assembly::Instruction::as()

    :cpp:func:`LIEF::assembly::Instruction::as`

.. |lief-asm-x86-instruction| lief-api:: lief.assembly.x86.Instruction

    :rust:struct:`lief::assembly::x86::Instruction`
    :cpp:class:`LIEF::assembly::x86::Instruction`
    :py:class:`lief.assembly.x86.Instruction`

.. |lief-asm-arm-instruction| lief-api:: lief.assembly.arm.Instruction

    :rust:struct:`lief::assembly::arm::Instruction`
    :cpp:class:`LIEF::assembly::arm::Instruction`
    :py:class:`lief.assembly.arm.Instruction`

.. |lief-asm-aarch64-instruction| lief-api:: lief.assembly.aarch64.Instruction

    :rust:struct:`lief::assembly::aarch64::Instruction`
    :cpp:class:`LIEF::assembly::aarch64::Instruction`
    :py:class:`lief.assembly.aarch64.Instruction`

.. |lief-asm-powerpc-instruction| lief-api:: lief.assembly.powerpc.Instruction

    :rust:struct:`lief::assembly::powerpc::Instruction`
    :cpp:class:`LIEF::assembly::powerpc::Instruction`
    :py:class:`lief.assembly.powerpc.Instruction`

.. |lief-asm-mips-instruction| lief-api:: lief.assembly.mips.Instruction

    :rust:struct:`lief::assembly::mips::Instruction`
    :cpp:class:`LIEF::assembly::mips::Instruction`
    :py:class:`lief.assembly.mips.Instruction`

.. |lief-asm-riscv-instruction| lief-api:: lief.assembly.riscv.Instruction

    :rust:struct:`lief::assembly::riscv::Instruction`
    :cpp:class:`LIEF::assembly::riscv::Instruction`
    :py:class:`lief.assembly.riscv.Instruction`

.. |lief-asm-ebpf-instruction| lief-api:: lief.assembly.ebpf.Instruction

    :rust:struct:`lief::assembly::ebpf::Instruction`
    :cpp:class:`LIEF::assembly::ebpf::Instruction`
    :py:class:`lief.assembly.ebpf.Instruction`


.. |lief-asm-AssemblerConfig| lief-api:: lief.assembly.AssemblerConfig

    :rust:struct:`lief::assembly::AssemblerConfig`
    :cpp:class:`LIEF::assembly::AssemblerConfig`
    :py:class:`lief.assembly.AssemblerConfig`

.. COFF Format ================================================================

.. |lief-coff-parse| lief-api:: lief.COFF.parse()

    :rust:method:`lief::coff::Binary::parse [struct]`
    :py:func:`lief.COFF.parse`
    :cpp:func:`LIEF::COFF::Parser::parse`

.. |lief-coff-section-coff_string| lief-api:: lief.COFF.Section.coff_string

    :rust:method:`lief::coff::Section::coff_string [struct]`
    :py:attr:`lief.COFF.Section.coff_string`
    :cpp:func:`LIEF::COFF::Section::coff_string`

.. |lief-coff-Binary| lief-api:: lief.COFF.Binary

    :rust:struct:`lief::coff::Binary`
    :py:class:`lief.COFF.Binary`
    :cpp:class:`LIEF::COFF::Binary`

.. |lief-coff-binary-disassemble| lief-api:: lief.COFF.Binary.disassemble()

    :rust:method:`lief::coff::Binary::disassemble_slice [struct]`
    :rust:method:`lief::coff::Binary::disassemble_function [struct]`
    :rust:method:`lief::coff::Binary::disassemble_symbol [struct]`
    :py:meth:`lief.COFF.Binary.disassemble`
    :py:meth:`lief.COFF.Binary.disassemble_from_bytes`
    :cpp:func:`LIEF::COFF::Binary::disassemble`

.. |lief-coff-binary-get_section| lief-api:: lief.COFF.Binary.get_section()

    :rust:method:`lief::coff::Binary::section_by_name [struct]`
    :py:meth:`lief.COFF.Binary.get_section`
    :cpp:func:`LIEF::COFF::Binary::get_section`

.. |lief-elf-DynamicEntryAuxiliary| lief-api:: lief.ELF.DynamicEntryAuxiliary

    :py:class:`lief.ELF.DynamicEntryAuxiliary`
    :cpp:class:`LIEF::ELF::DynamicEntryAuxiliary`
    :rust:struct:`lief::elf::dynamic::Auxiliary`

.. |lief-elf-DynamicEntryFilter| lief-api:: lief.ELF.DynamicEntryFilter

    :py:class:`lief.ELF.DynamicEntryFilter`
    :cpp:class:`LIEF::ELF::DynamicEntryFilter`
    :rust:struct:`lief::elf::dynamic::Filter`

.. |lief-pe-check_layout| lief-api:: lief.PE.check_layout()

    :py:func:`lief.PE.check_layout`
    :cpp:func:`LIEF::PE::check_layout`
    :rust:func:`lief::pe::check_layout`
    :rust:func:`lief::pe::check_layout_with_mode`

.. |lief-pe-layout_mode| lief-api:: lief.PE.LAYOUT_MODE

    :py:class:`lief.PE.LAYOUT_MODE`
    :cpp:enum:`LIEF::PE::LAYOUT_MODE`
    :rust:enum:`lief::pe::LayoutMode`

.. |lief-macho-check_layout| lief-api:: lief.MachO.check_layout()

    :py:func:`lief.MachO.check_layout`
    :cpp:func:`LIEF::MachO::check_layout`
    :rust:func:`lief::macho::check_layout`
    :rust:func:`lief::macho::check_fat_layout`

.. |lief-elf-check_layout| lief-api:: lief.ELF.check_layout()

    :py:func:`lief.ELF.check_layout`
    :cpp:func:`LIEF::ELF::check_layout`
    :rust:func:`lief::elf::check_layout`

.. |lief-assembly-mips-Instruction-operands| lief-api:: lief.assembly.mips.Instruction.operands()

    :rust:method:`lief::assembly::mips::Instruction::operands [struct]`
    :py:attr:`lief.assembly.mips.Instruction.operands`
    :cpp:func:`LIEF::assembly::mips::Instruction::operands`

.. |lief-assembly-powerpc-Instruction-operands| lief-api:: lief.assembly.powerpc.Instruction.operands()

    :rust:method:`lief::assembly::powerpc::Instruction::operands [struct]`
    :py:attr:`lief.assembly.powerpc.Instruction.operands`
    :cpp:func:`LIEF::assembly::powerpc::Instruction::operands`

.. |lief-assembly-ebpf-Instruction-operands| lief-api:: lief.assembly.ebpf.Instruction.operands()

    :rust:method:`lief::assembly::ebpf::Instruction::operands [struct]`
    :py:attr:`lief.assembly.ebpf.Instruction.operands`
    :cpp:func:`LIEF::assembly::ebpf::Instruction::operands`

.. |lief-assembly-riscv-Instruction-operands| lief-api:: lief.assembly.riscv.Instruction.operands()

    :rust:method:`lief::assembly::riscv::Instruction::operands [struct]`
    :py:attr:`lief.assembly.riscv.Instruction.operands`
    :cpp:func:`LIEF::assembly::riscv::Instruction::operands`

.. |lief-assembly-x86-Instruction-has_lock_prefix| lief-api:: lief.assembly.x86.Instruction.has_lock_prefix()

    :rust:method:`lief::assembly::x86::Instruction::has_lock_prefix [struct]`
    :py:attr:`lief.assembly.x86.Instruction.has_lock_prefix`
    :cpp:func:`LIEF::assembly::x86::Instruction::has_lock_prefix`

.. |lief-assembly-x86-Instruction-is_lockable| lief-api:: lief.assembly.x86.Instruction.is_lockable()

    :rust:method:`lief::assembly::x86::Instruction::is_lockable [struct]`
    :py:attr:`lief.assembly.x86.Instruction.is_lockable`
    :cpp:func:`LIEF::assembly::x86::Instruction::is_lockable`

.. |lief-assembly-x86-Instruction-is_atomic| lief-api:: lief.assembly.x86.Instruction.is_atomic()

    :rust:method:`lief::assembly::x86::Instruction::is_atomic [struct]`
    :py:attr:`lief.assembly.x86.Instruction.is_atomic`
    :cpp:func:`LIEF::assembly::x86::Instruction::is_atomic`

.. |lief-assembly-x86-Instruction-lock| lief-api:: lief.assembly.x86.Instruction.lock()

    :rust:method:`lief::assembly::x86::Instruction::lock [struct]`
    :py:meth:`lief.assembly.x86.Instruction.lock`
    :cpp:func:`LIEF::assembly::x86::Instruction::lock`

.. |lief-assembly-x86-Instruction-unlock| lief-api:: lief.assembly.x86.Instruction.unlock()

    :rust:method:`lief::assembly::x86::Instruction::unlock [struct]`
    :py:meth:`lief.assembly.x86.Instruction.unlock`
    :cpp:func:`LIEF::assembly::x86::Instruction::unlock`

.. Runtime ====================================================================

.. |lief-runtime-enabled| lief-api:: lief.runtime.enabled

    :rust:func:`lief::runtime::enabled`
    :py:attr:`lief.runtime.enabled`
    :cpp:func:`LIEF::runtime::is_enabled`

.. |lief-runtime-platform| lief-api:: lief.runtime.platform

    :rust:func:`lief::runtime::platform`
    :py:attr:`lief.runtime.platform`
    :cpp:func:`LIEF::runtime::platform`

.. |lief-runtime-arch| lief-api:: lief.runtime.arch

    :rust:func:`lief::runtime::arch`
    :py:attr:`lief.runtime.arch`
    :cpp:func:`LIEF::runtime::arch`

.. |lief-runtime-host| lief-api:: lief.runtime.Host

    :rust:struct:`lief::runtime::Host`
    :py:class:`lief.runtime.Host`
    :cpp:class:`LIEF::runtime::Host`

.. |lief-runtime-assemble| lief-api:: lief.runtime.assemble()

    :rust:func:`lief::runtime::assemble`
    :rust:func:`lief::runtime::assemble_with_config`
    :py:func:`lief.runtime.assemble`
    :cpp:func:`LIEF::runtime::assemble`

.. |lief-runtime-disassemble| lief-api:: lief.runtime.disassemble()

    :rust:func:`lief::runtime::disassemble`
    :py:func:`lief.runtime.disassemble`
    :cpp:func:`LIEF::runtime::disassemble`

.. |lief-runtime-process| lief-api:: lief.runtime.Process

    :rust:struct:`lief::runtime::Process`
    :py:class:`lief.runtime.Process`
    :cpp:class:`LIEF::runtime::Process`

.. |lief-runtime-linux-host| lief-api:: lief.runtime.linux.Host

    :rust:struct:`lief::runtime::linux::Host`
    :py:class:`lief.runtime.linux.Host`
    :cpp:class:`LIEF::runtime::Linux::Host`

.. |lief-runtime-linux-host-sys_name| lief-api:: lief.runtime.linux.Host.sys_name()

    :rust:method:`lief::runtime::linux::Host::sys_name [struct]`
    :py:attr:`lief.runtime.linux.Host.sys_name`
    :cpp:func:`LIEF::runtime::Linux::Host::sys_name`

.. |lief-runtime-linux-host-sys_release| lief-api:: lief.runtime.linux.Host.sys_release()

    :rust:method:`lief::runtime::linux::Host::sys_release [struct]`
    :py:attr:`lief.runtime.linux.Host.sys_release`
    :cpp:func:`LIEF::runtime::Linux::Host::sys_release`

.. |lief-runtime-linux-host-sys_version| lief-api:: lief.runtime.linux.Host.sys_version()

    :rust:method:`lief::runtime::linux::Host::sys_version [struct]`
    :py:attr:`lief.runtime.linux.Host.sys_version`
    :cpp:func:`LIEF::runtime::Linux::Host::sys_version`

.. |lief-runtime-linux-host-hardware| lief-api:: lief.runtime.linux.Host.hardware()

    :rust:method:`lief::runtime::linux::Host::hardware [struct]`
    :py:attr:`lief.runtime.linux.Host.hardware`
    :cpp:func:`LIEF::runtime::Linux::Host::hardware`

.. |lief-runtime-linux-process| lief-api:: lief.runtime.linux.Process

    :rust:struct:`lief::runtime::linux::Process`
    :py:class:`lief.runtime.linux.Process`
    :cpp:class:`LIEF::runtime::Linux::Process`

.. |lief-runtime-linux-process-glibc_version| lief-api:: lief.runtime.linux.Process.glibc_version()

    :rust:method:`lief::runtime::linux::Process::glibc_version [struct]`
    :py:attr:`lief.runtime.linux.Process.glibc_version`
    :cpp:func:`LIEF::runtime::Linux::Process::glibc_version`

.. |lief-runtime-memory| lief-api:: lief.runtime.Memory

    :rust:struct:`lief::runtime::Memory`
    :py:class:`lief.runtime.Memory`
    :cpp:class:`LIEF::runtime::Memory`

.. |lief-runtime-memory-mmap_hint| lief-api:: lief.runtime.Memory.mmap_hint()

    :rust:method:`lief::runtime::Memory::mmap_hint [struct]`
    :py:meth:`lief.runtime.Memory.mmap_hint`
    :cpp:func:`LIEF::runtime::Memory::mmap_hint`

.. |lief-runtime-memory-chunk| lief-api:: lief.runtime.Memory.Chunk

    :rust:struct:`lief::runtime::memory::Chunk`
    :py:class:`lief.runtime.Memory.Chunk`
    :cpp:class:`LIEF::runtime::Memory::Chunk`

.. |lief-runtime-memory-chunk-deallocate| lief-api:: lief.runtime.Memory.Chunk.deallocate()

    :rust:method:`lief::runtime::memory::Chunk::deallocate [struct]`
    :py:meth:`lief.runtime.Memory.Chunk.deallocate`
    :cpp:func:`LIEF::runtime::Memory::Chunk::deallocate`

.. |lief-runtime-memory-chunk-cache_flush| lief-api:: lief.runtime.Memory.Chunk.cache_flush()

    :rust:method:`lief::runtime::memory::Chunk::cache_flush [struct]`
    :py:meth:`lief.runtime.Memory.Chunk.cache_flush`
    :cpp:func:`LIEF::runtime::Memory::Chunk::cache_flush`

.. |lief-runtime-memory-perm| lief-api:: lief.runtime.Memory.PERM

    :rust:struct:`lief::runtime::memory::Perm`
    :py:class:`lief.runtime.Memory.PERM`
    :cpp:enum:`LIEF::runtime::Memory::PERM`

.. |lief-runtime-memorylayout| lief-api:: lief.runtime.MemoryLayout

    :py:class:`lief.runtime.MemoryLayout`
    :cpp:class:`LIEF::runtime::MemoryLayout`

.. |lief-runtime-memorylayout-region| lief-api:: lief.runtime.MemoryLayout.Region

    :rust:struct:`lief::runtime::Region`
    :py:class:`lief.runtime.MemoryLayout.Region`
    :cpp:class:`LIEF::runtime::MemoryLayout::Region`

.. |lief-runtime-memorylayout-region-permissions| lief-api:: lief.runtime.MemoryLayout.Region.permissions()

    :rust:method:`lief::runtime::Region::permissions [struct]`
    :py:attr:`lief.runtime.MemoryLayout.Region.permissions`
    :cpp:func:`LIEF::runtime::MemoryLayout::Region::permissions`

.. |lief-runtime-memory_layout| lief-api:: lief.runtime.memory_layout()

    :rust:func:`lief::runtime::memory_layout`
    :py:func:`lief.runtime.memory_layout`
    :cpp:func:`LIEF::runtime::memory_layout`

.. |lief-runtime-module| lief-api:: lief.runtime.Module

    :rust:trait:`lief::runtime::module::Module`
    :py:class:`lief.runtime.Module`
    :cpp:class:`LIEF::runtime::Module`

.. |lief-runtime-module-dump| lief-api:: lief.runtime.Module.dump()

    :rust:method:`lief::runtime::module::Module::dump [trait]`
    :py:meth:`lief.runtime.Module.dump`
    :cpp:func:`LIEF::runtime::Module::dump`

.. |lief-runtime-module_from_name| lief-api:: lief.runtime.module_from_name()

    :rust:func:`lief::runtime::module_from_name`
    :py:func:`lief.runtime.module_from_name`
    :cpp:func:`LIEF::runtime::module_from_name`

.. |lief-runtime-module_from_path| lief-api:: lief.runtime.module_from_path()

    :rust:func:`lief::runtime::module_from_path`
    :py:func:`lief.runtime.module_from_path`
    :cpp:func:`LIEF::runtime::module_from_path`

.. |lief-runtime-module_from_addr| lief-api:: lief.runtime.module_from_addr()

    :rust:func:`lief::runtime::module_from_addr`
    :py:func:`lief.runtime.module_from_addr`
    :cpp:func:`LIEF::runtime::module_from_addr`

.. |lief-runtime-current_module| lief-api:: lief.runtime.current_module()

    :rust:func:`lief::runtime::current_module`
    :py:func:`lief.runtime.current_module`
    :cpp:func:`LIEF::runtime::current_module`

.. |lief-runtime-linux-module| lief-api:: lief.runtime.linux.Module

    :rust:struct:`lief::runtime::linux::Module`
    :py:class:`lief.runtime.linux.Module`
    :cpp:class:`LIEF::runtime::Linux::Module`

.. |lief-runtime-linux-dlopen| lief-api:: lief.runtime.linux.dlopen()

    :rust:func:`lief::runtime::linux::dlopen`
    :py:func:`lief.runtime.linux.dlopen`
    :cpp:func:`LIEF::runtime::Linux::dlopen`

.. |lief-runtime-linux-module-dlsym| lief-api:: lief.runtime.linux.Module.dlsym()

    :rust:method:`lief::runtime::linux::Module::dlsym [struct]`
    :py:meth:`lief.runtime.linux.Module.dlsym`
    :cpp:func:`LIEF::runtime::Linux::Module::dlsym`

.. |lief-runtime-windows-module| lief-api:: lief.runtime.windows.Module

    :rust:struct:`lief::runtime::windows::Module`
    :py:class:`lief.runtime.windows.Module`
    :cpp:class:`LIEF::runtime::windows::Module`

.. |lief-runtime-windows-process| lief-api:: lief.runtime.windows.Process

    :rust:struct:`lief::runtime::windows::Process`
    :py:class:`lief.runtime.windows.Process`
    :cpp:class:`LIEF::runtime::windows::Process`

.. |lief-runtime-windows-peb| lief-api:: lief.runtime.windows.PEB

    :rust:struct:`lief::runtime::windows::PEB`
    :py:class:`lief.runtime.windows.PEB`
    :cpp:class:`LIEF::runtime::windows::PEB`


.. |lief-runtime-windows-peb-entries| lief-api:: lief.runtime.windows.PEB.entries

    :rust:method:`lief::runtime::windows::PEB::entries [struct]`
    :py:attr:`lief.runtime.windows.PEB.entries`
    :cpp:func:`LIEF::runtime::windows::PEB::entries`

.. |lief-runtime-windows-ldr| lief-api:: lief.runtime.windows.LdrDataTableEntry

    :rust:struct:`lief::runtime::windows::LdrDataTableEntry`
    :py:class:`lief.runtime.windows.LdrDataTableEntry`
    :cpp:class:`LIEF::runtime::windows::LdrDataTableEntry`

.. |lief-runtime-windows-host| lief-api:: lief.runtime.windows.Host

    :rust:struct:`lief::runtime::windows::Host`
    :py:class:`lief.runtime.windows.Host`
    :cpp:class:`LIEF::runtime::windows::Host`

.. |lief-runtime-windows-host-version| lief-api:: lief.runtime.windows.Host.version()

    :rust:method:`lief::runtime::windows::Host::version [struct]`
    :py:attr:`lief.runtime.windows.Host.version`
    :cpp:func:`LIEF::runtime::windows::Host::version`

.. |lief-runtime-osx-module| lief-api:: lief.runtime.osx.Module

    :rust:struct:`lief::runtime::osx::Module`
    :py:class:`lief.runtime.osx.Module`
    :cpp:class:`LIEF::runtime::osx::Module`

.. |lief-runtime-osx-host| lief-api:: lief.runtime.osx.Host

    :rust:struct:`lief::runtime::osx::Host`
    :py:class:`lief.runtime.osx.Host`
    :cpp:class:`LIEF::runtime::osx::Host`

.. |lief-runtime-osx-host-os_version_name| lief-api:: lief.runtime.osx.Host.os_version_name()

    :rust:method:`lief::runtime::osx::Host::os_version_name [struct]`
    :py:attr:`lief.runtime.osx.Host.os_version_name`
    :cpp:func:`LIEF::runtime::osx::Host::os_version_name`

.. |lief-runtime-osx-host-is-sip-enabled| lief-api:: lief.runtime.osx.Host.is_sip_enabled

    :rust:method:`lief::runtime::osx::Host::is_sip_enabled [struct]`
    :py:attr:`lief.runtime.osx.Host.is_sip_enabled`
    :cpp:func:`LIEF::runtime::osx::Host::is_sip_enabled`

.. |lief-runtime-osx-process| lief-api:: lief.runtime.osx.Process

    :rust:struct:`lief::runtime::osx::Process`
    :py:class:`lief.runtime.osx.Process`
    :cpp:class:`LIEF::runtime::osx::Process`

.. |lief-runtime-osx-process-dyld_version| lief-api:: lief.runtime.osx.Process.dyld_version()

    :rust:method:`lief::runtime::osx::Process::dyld_version [struct]`
    :py:attr:`lief.runtime.osx.Process.dyld_version`
    :cpp:func:`LIEF::runtime::osx::Process::dyld_version`

.. |lief-runtime-android-host| lief-api:: lief.runtime.android.Host

    :rust:struct:`lief::runtime::android::Host`
    :py:class:`lief.runtime.android.Host`
    :cpp:class:`LIEF::runtime::android::Host`

.. |lief-runtime-android-host-sdk_version| lief-api:: lief.runtime.android.Host.sdk_version()

    :rust:method:`lief::runtime::android::Host::sdk_version [struct]`
    :py:attr:`lief.runtime.android.Host.sdk_version`
    :cpp:func:`LIEF::runtime::android::Host::sdk_version`

.. |lief-runtime-android-process| lief-api:: lief.runtime.android.Process

    :rust:struct:`lief::runtime::android::Process`
    :py:class:`lief.runtime.android.Process`
    :cpp:class:`LIEF::runtime::android::Process`

.. |lief-runtime-android-process-get_system_property| lief-api:: lief.runtime.android.Process.get_system_property()

    :rust:method:`lief::runtime::android::Process::get_system_property [struct]`
    :py:meth:`lief.runtime.android.Process.get_system_property`
    :cpp:func:`LIEF::runtime::android::Process::get_system_property`

.. |lief-runtime-android-process-properties| lief-api:: lief.runtime.android.Process.properties()

    :rust:method:`lief::runtime::android::Process::properties [struct]`
    :py:attr:`lief.runtime.android.Process.properties`
    :cpp:func:`LIEF::runtime::android::Process::properties`

.. |lief-runtime-android-property| lief-api:: lief.runtime.android.Property

    :rust:struct:`lief::runtime::android::Property`
    :py:class:`lief.runtime.android.Property`
    :cpp:class:`LIEF::runtime::android::Property`

.. |lief-runtime-android-module| lief-api:: lief.runtime.android.Module

    :rust:struct:`lief::runtime::android::Module`
    :py:class:`lief.runtime.android.Module`
    :cpp:class:`LIEF::runtime::android::Module`

.. |lief-runtime-android-dlopen| lief-api:: lief.runtime.android.dlopen()

    :rust:func:`lief::runtime::android::dlopen`
    :py:func:`lief.runtime.android.dlopen`
    :cpp:func:`LIEF::runtime::android::dlopen`

.. |lief-runtime-android-module-dlsym| lief-api:: lief.runtime.android.Module.dlsym()

    :rust:method:`lief::runtime::android::Module::dlsym [struct]`
    :py:meth:`lief.runtime.android.Module.dlsym`
    :cpp:func:`LIEF::runtime::android::Module::dlsym`
```
