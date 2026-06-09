from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import PurePosixPath

import tree_sitter_c
import tree_sitter_cpp
from tree_sitter import Language, Node, Parser


_C_EXTENSIONS = {".c"}
_CPP_EXTENSIONS = {".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx"}
_AMBIGUOUS_HEADER_EXTENSIONS = {".h"}
_FUNCTION_NODE_TYPES = {"function_definition"}
_NAME_NODE_TYPES = {
    "destructor_name",
    "field_identifier",
    "identifier",
    "operator_name",
}


@dataclass(frozen=True)
class ExtractedFunctionContext:
    content: str
    start_line: int
    end_line: int
    function_name: str | None
    parser_name: str


class SourceContextExtractor:
    """Extract bounded C/C++ function context without compiling or executing code."""

    def __init__(self, *, max_file_bytes: int, max_context_chars: int) -> None:
        self.max_file_bytes = max_file_bytes
        self.max_context_chars = max_context_chars

    def extract_function(
        self,
        *,
        source: str,
        file_path: str,
        target_line: int,
    ) -> ExtractedFunctionContext | None:
        if target_line < 1 or "\x00" in source:
            return None

        source_bytes = source.encode("utf-8")
        if len(source_bytes) > self.max_file_bytes:
            return None

        parser_names = _parser_names_for_path(file_path)
        for parser_name in parser_names:
            context = _extract_with_parser(
                source=source,
                source_bytes=source_bytes,
                target_line=target_line,
                parser_name=parser_name,
            )
            if context is None or len(context.content) > self.max_context_chars:
                continue
            return context
        return None


def _parser_names_for_path(file_path: str) -> tuple[str, ...]:
    extension = PurePosixPath(file_path.replace("\\", "/")).suffix.casefold()
    if extension in _C_EXTENSIONS:
        return ("tree-sitter-c",)
    if extension in _CPP_EXTENSIONS:
        return ("tree-sitter-cpp",)
    if extension in _AMBIGUOUS_HEADER_EXTENSIONS:
        return ("tree-sitter-c", "tree-sitter-cpp")
    return ()


def _extract_with_parser(
    *,
    source: str,
    source_bytes: bytes,
    target_line: int,
    parser_name: str,
) -> ExtractedFunctionContext | None:
    try:
        tree = _parser(parser_name).parse(source_bytes)
        function = _function_at_line(tree.root_node, target_line)
    except (TypeError, ValueError):
        return None

    if function is None or function.has_error:
        return None

    content = source_bytes[function.start_byte : function.end_byte].decode("utf-8")
    return ExtractedFunctionContext(
        content=content,
        start_line=function.start_point.row + 1,
        end_line=function.end_point.row + 1,
        function_name=_function_name(function, source_bytes),
        parser_name=parser_name,
    )


@lru_cache(maxsize=2)
def _parser(parser_name: str) -> Parser:
    if parser_name == "tree-sitter-c":
        language = Language(tree_sitter_c.language())
    elif parser_name == "tree-sitter-cpp":
        language = Language(tree_sitter_cpp.language())
    else:
        raise ValueError(f"Unsupported parser: {parser_name}")
    return Parser(language)


def _function_at_line(root: Node, target_line: int) -> Node | None:
    target_row = target_line - 1
    if target_row < root.start_point.row or target_row > root.end_point.row:
        return None

    node = root.descendant_for_point_range(
        (target_row, 0),
        (target_row, 0),
    )
    while node is not None:
        if node.type in _FUNCTION_NODE_TYPES:
            return node
        node = node.parent
    return None


def _function_name(function: Node, source_bytes: bytes) -> str | None:
    declarator = function.child_by_field_name("declarator")
    if declarator is None:
        return None

    while True:
        nested = declarator.child_by_field_name("declarator")
        if nested is None:
            break
        declarator = nested

    candidates = [
        node
        for node in _walk(declarator)
        if node.type in _NAME_NODE_TYPES
    ]
    if not candidates:
        return None
    name = source_bytes[candidates[-1].start_byte : candidates[-1].end_byte]
    return name.decode("utf-8", errors="replace")


def _walk(node: Node):
    yield node
    for child in node.named_children:
        yield from _walk(child)
