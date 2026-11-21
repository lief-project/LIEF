from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from bs4 import BeautifulSoup
from docutils import nodes
from docutils.nodes import Element, reference
from sphinx.addnodes import pending_xref
from sphinx.domains import Domain, ObjType
from sphinx.locale import _
from sphinx.roles import XRefRole
from sphinx.util import logging

if TYPE_CHECKING:
    from collections.abc import Iterator
    from collections.abc import Set as AbstractSet

    from sphinx.builders import Builder
    from sphinx.environment import BuildEnvironment
    from sphinx.util.typing import RoleFunction

logger = logging.getLogger(__name__)


class RustXRef(XRefRole):
    def process_link(self, env, refnode, has_explicit_title, title, target):
        return title, target


class RustDomain(Domain):
    name = "rust"
    label = "Rust"

    object_types: ClassVar[dict[str, ObjType]] = {
        # ObjType(
        # lname: localized name of the type
        # roles: all the roles that can refer to an object of this type
        # attrs: object attributes
        "struct": ObjType(_("struct"), "struct"),
        "trait": ObjType(_("trait"), "trait"),
        "method": ObjType(_("method"), "method"),
        "tymethod": ObjType(_("tymethod"), "tymethod"),
        "module": ObjType(_("module"), "module"),
        "member": ObjType(_("member"), "member"),
        "enum": ObjType(_("enum"), "enum"),
        "function": ObjType(_("function"), "func"),
    }

    directives: ClassVar[dict[str, Any]] = {}

    roles: ClassVar[dict[str, RoleFunction | XRefRole]] = {
        "struct": RustXRef(),
        "trait": RustXRef(),
        "method": RustXRef(),
        "tymethod": RustXRef(),
        "module": RustXRef(),
        "member": RustXRef(),
        "enum": RustXRef(),
        "func": RustXRef(),
    }

    initial_data: ClassVar[dict[str, dict[str, tuple[Any]]]] = {
        "objects": {},  # fullname -> docname, objtype
    }

    def clear_doc(self, docname: str) -> None:
        return

    def process_doc(
        self, env: BuildEnvironment, docname: str, document: nodes.document
    ) -> None:
        return

    def process_field_xref(self, pnode: pending_xref) -> None:
        return

    def merge_domaindata(
        self, docnames: AbstractSet[str], otherdata: dict[str, Any]
    ) -> None:
        return

    def gen_url(self, env: BuildEnvironment, target: str, url: str) -> str | None:
        config = env.config
        if config.lief_rust_doc_check is not None:
            path: Path = config.lief_rust_doc_check / url
            target_name = path.name

            if "#" in target_name:
                filename, anchor = target_name.split("#")
                normalized = path.parent / filename
                if not normalized.exists():
                    logger.warning("Path %s for %s does not exist", url, target)
                    return None
                html = normalized.read_text()
                soup = BeautifulSoup(html, "html.parser")
                if soup.find(id=anchor) is None:
                    logger.warning(
                        "Missing reference: %s in %s for %s", anchor, normalized, target
                    )
                    return None

            elif not path.exists():
                logger.warning("Path %s for %s does not exist", url, target)
                return None

        url_domain = (
            config.lief_rust_doc_base_url
            if config.lief_is_release
            else config.lief_rust_doc_nightly_base_url
        )

        return f"{url_domain}/{url}"

    def _find_struct(self, env: BuildEnvironment, target: str) -> str | None:
        parts = target.split("::")
        prefix = "/".join(parts[:-1])
        suffix = f"struct.{parts[-1]}.html"

        return self.gen_url(env, target, f"{prefix}/{suffix}")

    def _find_module(self, env: BuildEnvironment, target: str) -> str | None:
        parts = target.split("::")
        prefix = "/".join(parts)
        suffix = "index.html"

        return self.gen_url(env, target, f"{prefix}/{suffix}")

    def _find_trait(self, env: BuildEnvironment, target: str) -> str | None:
        """
        e.g. :rust:trait:`lief::generic::Symbol`
        """
        parts = target.split("::")
        prefix = "/".join(parts[:-1])
        suffix = f"trait.{parts[-1]}.html"

        return self.gen_url(env, target, f"{prefix}/{suffix}")

    def _find_method(self, env: BuildEnvironment, target: str, typ: str) -> str | None:
        """
        e.g. :rust:method:`lief::Relocation::address [trait]`
        """
        ref, spec = target.split(" ")
        spec = spec.replace("[", "").replace("]", "")

        parts = ref.split("::")
        prefix = "/".join(parts[:-2])
        suffix = f"{spec}.{parts[-2]}.html#{typ}.{parts[-1]}"

        return self.gen_url(env, target, f"{prefix}/{suffix}")

    def _find_member(self, env: BuildEnvironment, target: str) -> str | None:
        """
        e.g. :rust:member:`lief::Range::low [struct]`
        """
        ref, spec = target.split(" ")
        spec = spec.replace("[", "").replace("]", "")

        parts = ref.split("::")
        prefix = "/".join(parts[:-2])
        suffix = f"{spec}.{parts[-2]}.html#structfield.{parts[-1]}"

        return self.gen_url(env, target, f"{prefix}/{suffix}")

    def _find_enum(self, env: BuildEnvironment, target: str) -> str | None:
        """
        e.g. :rust:enum:`lief::elf::header::Class`
        """
        parts = target.split("::")
        prefix = "/".join(parts[:-1])
        suffix = f"enum.{parts[-1]}.html"

        return self.gen_url(env, target, f"{prefix}/{suffix}")

    def _find_func(self, env: BuildEnvironment, target: str) -> str | None:
        """
        e.g. :rust:func:`lief::is_extended`
        """
        parts = target.split("::")
        prefix = "/".join(parts[:-1])
        suffix = f"fn.{parts[-1]}.html"

        return self.gen_url(env, target, f"{prefix}/{suffix}")

    def _resolve_xref_impl(
        self, env: BuildEnvironment, typ: str, target: str
    ) -> str | None:
        if typ == "struct":
            return self._find_struct(env, target)

        if typ == "module":
            return self._find_module(env, target)

        if typ == "trait":
            return self._find_trait(env, target)

        if typ in {"tymethod", "method"}:
            return self._find_method(env, target, typ)

        if typ == "member":
            return self._find_member(env, target)

        if typ == "enum":
            return self._find_enum(env, target)

        if typ == "func":
            return self._find_func(env, target)

        logger.warning("Can't compute xref for: %s (%s)", target, typ)
        return None

    def resolve_xref(
        self,
        env: BuildEnvironment,
        fromdocname: str,
        builder: Builder,
        typ: str,
        target: str,
        node: pending_xref,
        contnode: Element,
    ) -> reference | None:
        refuri = self._resolve_xref_impl(env, typ, target)
        # strip the [<info>] from the text
        text_node: nodes.Text = contnode.children[0]
        contnode.children = [nodes.Text(text_node.split(" ")[0])]

        if refuri is None:
            ref = reference("", "", refuri="#")
            ref += contnode
            return ref

        ref = reference("", "", refuri=refuri)
        ref += contnode
        return ref

    def resolve_any_xref(
        self,
        env: BuildEnvironment,
        fromdocname: str,
        builder: Builder,
        target: str,
        node: pending_xref,
        contnode: Element,
    ) -> list[tuple[str, reference]]:
        return []

    def get_objects(self) -> Iterator[tuple[str, str, str, str, str, int]]:
        return
        yield
