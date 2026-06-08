from app.services.source_context_extractor import SourceContextExtractor


def _extractor(
    *,
    max_file_bytes: int = 100_000,
    max_context_chars: int = 10_000,
) -> SourceContextExtractor:
    return SourceContextExtractor(
        max_file_bytes=max_file_bytes,
        max_context_chars=max_context_chars,
    )


def test_extracts_complete_c_function_containing_finding_line() -> None:
    source = """#include <stdio.h>

static int open_file(const char *path)
{
    if (path == NULL) {
        return -1;
    }
    return 0;
}

int other(void)
{
    return 1;
}
"""

    context = _extractor().extract_function(
        source=source,
        file_path="src/example.c",
        target_line=6,
    )

    assert context is not None
    assert context.start_line == 3
    assert context.end_line == 9
    assert context.function_name == "open_file"
    assert context.parser_name == "tree-sitter-c"
    assert "int other" not in context.content
    assert "return -1;" in context.content


def test_extracts_complete_cpp_method() -> None:
    source = """class Worker {
public:
    int process(int value)
    {
        return value + 1;
    }
};
"""

    context = _extractor().extract_function(
        source=source,
        file_path="src/worker.cpp",
        target_line=5,
    )

    assert context is not None
    assert context.function_name == "process"
    assert context.parser_name == "tree-sitter-cpp"
    assert context.content.startswith("int process")


def test_ambiguous_header_can_fall_back_to_cpp_parser() -> None:
    source = """class Worker {
public:
    int process()
    {
        return 0;
    }
};
"""

    context = _extractor().extract_function(
        source=source,
        file_path="include/worker.h",
        target_line=5,
    )

    assert context is not None
    assert context.parser_name == "tree-sitter-cpp"


def test_rejects_unsupported_binary_and_oversized_sources() -> None:
    extractor = _extractor(max_file_bytes=20)

    assert extractor.extract_function(
        source="int main(void) { return 0; }",
        file_path="README.md",
        target_line=1,
    ) is None
    assert extractor.extract_function(
        source="int main(void) {\x00 return 0; }",
        file_path="main.c",
        target_line=1,
    ) is None
    assert extractor.extract_function(
        source="int main(void) { return 0; }",
        file_path="main.c",
        target_line=1,
    ) is None


def test_rejects_function_that_exceeds_context_limit() -> None:
    source = """int large_function(void)
{
    return 0;
}
"""

    context = _extractor(max_context_chars=10).extract_function(
        source=source,
        file_path="src/large.c",
        target_line=3,
    )

    assert context is None


def test_returns_none_when_target_is_outside_any_function() -> None:
    context = _extractor().extract_function(
        source="#define VALUE 1\n\nint main(void) { return VALUE; }\n",
        file_path="src/main.c",
        target_line=1,
    )

    assert context is None
