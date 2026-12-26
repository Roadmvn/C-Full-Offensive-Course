import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
BEGINNER_ROOT = ROOT / "01-c-fundamentals"
FORBIDDEN_ONBOARDING_FILES = (
    "setup.ps1",
    "build.bat",
    "quiz-runner.py",
    "quiz.json",
)
DIRECT_LESSONS = tuple(
    BEGINNER_ROOT / "lessons" / name
    for name in (
        "01-hello-world.c",
        "02-variables.c",
        "03-if-else.c",
        "04-loops.c",
        "05-functions.c",
        "06-strings.c",
    )
)
NON_EXECUTABLE_C = re.compile(
    r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',
    re.DOTALL,
)


def executable_c_text(source: Path) -> str:
    return NON_EXECUTABLE_C.sub("", source.read_text(encoding="utf-8"))


def compiler_command(source: Path) -> list[str] | None:
    if os.name == "nt":
        compiler = shutil.which("cl")
        if compiler is None:
            return None
        return [compiler, "/nologo", "/W4", "/Zs", str(source)]

    for compiler_name in ("clang", "gcc"):
        compiler = shutil.which(compiler_name)
        if compiler is not None:
            sequencing_error = (
                "-Werror=unsequenced"
                if compiler_name == "clang"
                else "-Werror=sequence-point"
            )
            return [
                compiler,
                "-std=c11",
                "-Wall",
                "-Wextra",
                sequencing_error,
                "-fsyntax-only",
                str(source),
            ]
    return None


class BeginnerCCompilerTests(unittest.TestCase):
    def test_clang_escalates_unsequenced_warnings(self):
        def find_compiler(name):
            return "/toolchain/clang" if name == "clang" else None

        with (
            patch.object(os, "name", "posix"),
            patch.object(shutil, "which", side_effect=find_compiler),
        ):
            command = compiler_command(Path("lesson.c"))

        self.assertIn("-Werror=unsequenced", command)

    def test_gcc_escalates_sequence_point_warnings(self):
        def find_compiler(name):
            return "/toolchain/gcc" if name == "gcc" else None

        with (
            patch.object(os, "name", "posix"),
            patch.object(shutil, "which", side_effect=find_compiler),
        ):
            command = compiler_command(Path("lesson.c"))

        self.assertIn("-Werror=sequence-point", command)

    def test_all_beginner_examples_and_lessons_compile(self):
        topic_examples = tuple(sorted((BEGINNER_ROOT / "topics").rglob("example.c")))
        starters = tuple(sorted((BEGINNER_ROOT / "exercises").glob("*.c")))
        sources = topic_examples + DIRECT_LESSONS + starters
        command = compiler_command(sources[0])
        if command is None:
            self.skipTest("no supported C compiler found")

        for source in sources:
            with self.subTest(source=source.relative_to(ROOT)):
                command = compiler_command(source)
                completed = subprocess.run(
                    command,
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    0,
                    completed.returncode,
                    f"{source.relative_to(ROOT)} failed syntax validation\n"
                    f"stdout:\n{completed.stdout}\n"
                    f"stderr:\n{completed.stderr}",
                )


class BeginnerCRuntimeTests(unittest.TestCase):
    def setUp(self):
        command = compiler_command(DIRECT_LESSONS[0])
        if command is None:
            self.skipTest("no supported C compiler found")
        self.compiler = command[0]
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.directory = Path(workspace.name)
        self.binaries = {}

    def run_program(self, relative, *, user_input="", exit_code=0):
        if relative not in self.binaries:
            source = BEGINNER_ROOT / relative
            binary = self.directory / f"program{len(self.binaries)}"
            if os.name == "nt":
                binary = binary.with_suffix(".exe")
                flags = ["/nologo", "/std:c11", "/W4", "/utf-8", f"/Fe:{binary}"]
            else:
                flags = ["-std=c11", "-Wall", "-Wextra", "-o", str(binary)]
            build = subprocess.run(
                [self.compiler, *flags, str(source)],
                cwd=self.directory, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
            self.binaries[relative] = binary
        result = subprocess.run(
            [str(self.binaries[relative])], cwd=self.directory, input=user_input,
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, exit_code, result.stderr + result.stdout)
        return result.stdout

    def test_lesson_results(self):
        self.assertEqual(self.run_program("lessons/01-hello-world.c"), "Hello, World!\n")
        for name, line in (
            ("02-variables.c", "Score : 1000 points"),
            ("03-if-else.c", "Grade : C - Bien"),
            ("04-loops.c", "Tour numero 5"),
            ("05-functions.c", "5 + 3 = 8"),
        ):
            with self.subTest(lesson=name):
                self.assertIn(line, self.run_program("lessons/" + name))
        self.assertEqual(
            self.run_program("lessons/06-strings.c"),
            "[CODE]\n0 C\n1 O\n2 D\n3 E\nlength = 4\n[MODE]\n",
        )

    def test_ticket_office_example(self):
        self.assertEqual(
            self.run_program("solutions/tickets.c"),
            "Cinema\nTicket 1\nTicket 2\nTicket 3\n3 x 6 = 18\n",
        )

    def test_ticket_title_reads_one_line(self):
        example = "topics/07bis-Chaines/example.c"
        for title in ("La Lune", "A" * 40):
            with self.subTest(title=title):
                self.assertEqual(
                    self.run_program(example, user_input=title + "\n"),
                    f"Film?\nTicket [{title}]\nBytes = {len(title)}\n",
                )
        for title in ("", "A" * 41):
            with self.subTest(title=title):
                self.assertEqual(
                    self.run_program(example, user_input=title + "\n", exit_code=1),
                    "Film?\nExpected 1-40 bytes\n",
                )
        self.assertEqual(
            self.run_program(example, exit_code=1),
            "Film?\nNo input\n",
        )

    def test_solutions_match_learner_output_files(self):
        for stem in ("ex01-calculator", "ex02-fizzbuzz", "ex03-string-reverse"):
            with self.subTest(exercise=stem):
                starter = BEGINNER_ROOT / "exercises" / f"{stem}.c"
                expected = BEGINNER_ROOT / "expected" / f"{stem}.txt"
                self.assertTrue(starter.is_file())
                self.assertEqual(
                    self.run_program(f"solutions/{stem}.c"),
                    expected.read_text(encoding="utf-8"),
                )


class BeginnerCSourceRegressionTests(unittest.TestCase):
    def test_unsafe_sequencing_forms_do_not_return(self):
        operator_source = executable_c_text(
            BEGINNER_ROOT / "topics/03-Operateurs/example.c"
        )
        function_source = executable_c_text(
            BEGINNER_ROOT / "topics/06-Fonctions/example.c"
        )
        regressions = (
            (
                "pre-increment and x read in one printf",
                operator_source,
                r"\bprintf\s*\([^;]*\+\+\s*x\s*,\s*x\s*\)\s*;",
            ),
            (
                "post-increment and x read in one printf",
                operator_source,
                r"\bprintf\s*\([^;]*x\s*\+\+\s*,\s*x\s*\)\s*;",
            ),
            (
                "assignment of 5 to x inside printf arguments",
                operator_source,
                r"\bprintf\s*\([^;]*\(\s*x\s*=\s*5\s*\)[^;]*\)\s*;",
            ),
            (
                "executable SQUARE_MACRO(x++)",
                function_source,
                r"\bSQUARE_MACRO\s*\(\s*x\s*\+\+\s*\)",
            ),
        )

        for label, source, pattern in regressions:
            with self.subTest(regression=label):
                match = re.search(pattern, source)
                if match is not None:
                    self.fail(f"{label}: matched executable code {match.group(0)!r}")

    def test_ip_header_packing_supports_msvc_and_gnu_compilers(self):
        source = (
            BEGINNER_ROOT / "topics/10-Structs-Unions-Enums/example.c"
        ).read_text(encoding="utf-8")

        self.assertNotIn("struct __attribute__((packed))", source)
        self.assertIn("#if defined(_MSC_VER)", source)
        self.assertEqual(2, source.count("#pragma pack(push, 1)"))
        self.assertEqual(2, source.count("#pragma pack(pop)"))
        self.assertIn("#define PACKED_STRUCT", source)

    def test_struct_sizes_use_the_portable_size_t_format(self):
        source = (
            BEGINNER_ROOT / "topics/10-Structs-Unions-Enums/example.c"
        ).read_text(encoding="utf-8")

        self.assertNotIn("%lu", source)
        self.assertIn("%zu", source)


class BeginnerDocumentationTests(unittest.TestCase):
    def test_onboarding_only_references_existing_tools(self):
        for relative in ("README.md", "CHECKPOINT.md"):
            path = BEGINNER_ROOT / relative
            text = path.read_text(encoding="utf-8")
            for forbidden in FORBIDDEN_ONBOARDING_FILES:
                with self.subTest(path=path.relative_to(ROOT), forbidden=forbidden):
                    self.assertNotIn(forbidden, text)


if __name__ == "__main__":
    unittest.main()
