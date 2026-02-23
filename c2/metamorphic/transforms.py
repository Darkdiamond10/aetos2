"""
AETOS C2 — Metamorphic Code Transforms
────────────────────────────────────────
Source-level code transformations applied before compilation
to ensure each generated binary has a unique hash.

Transform categories:
  1. Dead code injection — insert unreachable but syntactically valid code
  2. Variable renaming — randomize local variable names
  3. Instruction substitution — replace operations with equivalent sequences
  4. Function reordering — shuffle function order in source
  5. String obfuscation — XOR-encode string literals
  6. Control flow alteration — add opaque predicates
  7. Junk data insertion — add random global data arrays
"""

import os
import re
import random
import string
import hashlib
from typing import List, Tuple


class TransformPipeline:
    """
    Applies a configurable sequence of code transformations to C/C++ source.
    Each transformation produces syntactically valid code with different
    structural characteristics.
    """

    def __init__(self, intensity: float = 0.7, seed: int = None):
        """
        Args:
            intensity: Transform intensity 0.0 (none) to 1.0 (maximum).
                       Controls how many transforms are applied and their depth.
            seed:      RNG seed for reproducibility. None = random.
        """
        self.intensity = max(0.0, min(1.0, intensity))
        self.rng = random.Random(seed if seed is not None else os.urandom(8))
        self._transform_log: List[str] = []

    @property
    def transform_log(self) -> List[str]:
        """Log of transforms applied in the last run."""
        return self._transform_log

    def apply_all(self, source: str) -> str:
        """Apply all enabled transforms to the source code."""
        self._transform_log = []

        # Determine which transforms to apply based on intensity
        transforms = [
            (0.2, "junk_globals",       self._inject_junk_globals),
            (0.3, "dead_code",          self._inject_dead_code),
            (0.4, "string_obfuscation", self._obfuscate_strings),
            (0.5, "variable_rename",    self._rename_variables),
            (0.6, "opaque_predicates",  self._add_opaque_predicates),
            (0.7, "instruction_sub",    self._substitute_instructions),
            (0.3, "comment_mutation",   self._mutate_comments),
            (0.2, "whitespace_morph",   self._morph_whitespace),
        ]

        for threshold, name, func in transforms:
            if self.intensity >= threshold:
                try:
                    source = func(source)
                    self._transform_log.append(name)
                except Exception as e:
                    # Transform failed — continue with unmodified source
                    self._transform_log.append(f"{name}:FAILED({e})")

        return source

    # ─── Transform: Junk Global Data ───────────────────────────────────────────

    def _inject_junk_globals(self, source: str) -> str:
        """Insert random global data arrays and constants."""
        num_junk = self.rng.randint(3, 8)
        junk_lines = []

        for _ in range(num_junk):
            name = self._rand_identifier()
            choice = self.rng.randint(0, 3)

            if choice == 0:
                # Random byte array
                size = self.rng.randint(8, 64)
                values = ', '.join(f'0x{self.rng.randint(0, 255):02x}' for _ in range(size))
                junk_lines.append(
                    f"static const unsigned char {name}[] = {{{values}}};"
                )
            elif choice == 1:
                # Random integer constant
                val = self.rng.randint(0, 0xFFFFFFFF)
                junk_lines.append(
                    f"static const unsigned int {name} = 0x{val:08x};"
                )
            elif choice == 2:
                # Random string
                strlen = self.rng.randint(8, 32)
                chars = ''.join(self.rng.choices(string.ascii_lowercase + string.digits, k=strlen))
                junk_lines.append(
                    f'static const char {name}[] = "{chars}";'
                )
            else:
                # Volatile variable (compiler can't optimize away)
                val = self.rng.randint(0, 0xFFFF)
                junk_lines.append(
                    f"static volatile int {name} = {val};"
                )

        # Insert after the first set of #include directives
        include_end = 0
        for match in re.finditer(r'^#include\s+[<"].*[>"]', source, re.MULTILINE):
            include_end = match.end()

        insert_pos = include_end + 1 if include_end > 0 else 0
        junk_block = "\n/* configuration data */\n" + "\n".join(junk_lines) + "\n"

        return source[:insert_pos] + junk_block + source[insert_pos:]

    # ─── Transform: Dead Code Injection ────────────────────────────────────────

    def _inject_dead_code(self, source: str) -> str:
        """Insert dead (unreachable) code blocks inside functions."""
        num_inserts = self.rng.randint(2, 5)
        
        dead_code_templates = [
            lambda: self._dead_code_if_false(),
            lambda: self._dead_code_unused_calc(),
            lambda: self._dead_code_volatile_loop(),
        ]

        # Find function body locations (look for opening braces after function signatures)
        brace_positions = [m.start() for m in re.finditer(r'\{', source)]

        if len(brace_positions) < 2:
            return source

        # Insert dead code at random brace positions
        insertions = []
        selected_positions = self.rng.sample(
            brace_positions[1:],  # skip first (might be namespace/class)
            min(num_inserts, len(brace_positions) - 1)
        )

        for pos in sorted(selected_positions, reverse=True):
            template = self.rng.choice(dead_code_templates)
            dead_code = template()
            source = source[:pos + 1] + "\n" + dead_code + "\n" + source[pos + 1:]

        return source

    def _dead_code_if_false(self) -> str:
        """Generate an if(false) block with realistic-looking code."""
        var1 = self._rand_identifier()
        var2 = self._rand_identifier()
        val = self.rng.randint(1000, 9999)
        return f"""    if (0) {{
        volatile int {var1} = {val};
        int {var2} = {var1} ^ 0x{self.rng.randint(0, 0xFFFF):04x};
        (void){var2};
    }}"""

    def _dead_code_unused_calc(self) -> str:
        """Generate an unused calculation."""
        var = self._rand_identifier()
        ops = ['+', '-', '^', '|', '&']
        op = self.rng.choice(ops)
        val1 = self.rng.randint(1, 255)
        val2 = self.rng.randint(1, 255)
        return f"    volatile int {var} = {val1} {op} {val2}; (void){var};"

    def _dead_code_volatile_loop(self) -> str:
        """Generate a volatile loop that executes but does nothing useful."""
        var = self._rand_identifier()
        count = self.rng.randint(1, 5)
        return f"""    for (volatile int {var} = 0; {var} < {count}; {var}++) {{
        __asm__ volatile("nop");
    }}"""

    # ─── Transform: String Obfuscation ──────────────────────────────────────────

    def _obfuscate_strings(self, source: str) -> str:
        """XOR-encode string literals and add runtime decode stubs."""
        # Find string literals (simple pattern, avoids includes and comments)
        string_pattern = re.compile(r'"([^"\\]{4,})"')
        
        # Collect strings and their positions
        matches = list(string_pattern.finditer(source))
        if not matches:
            return source

        # Only obfuscate a subset to avoid breaking format strings etc.
        max_obfuscate = max(1, int(len(matches) * self.intensity * 0.3))
        selected = self.rng.sample(matches, min(max_obfuscate, len(matches)))

        decode_functions = []
        replacements = []

        for match in selected:
            original = match.group(1)
            
            # Skip if it contains format specifiers or escape sequences
            if '%' in original or '\\' in original:
                continue

            # Generate XOR key and encode
            key = self.rng.randint(1, 254)
            encoded = [ord(c) ^ key for c in original]
            encoded_str = ', '.join(f'0x{b:02x}' for b in encoded)

            func_name = self._rand_identifier()
            array_name = self._rand_identifier()

            # Generate decode function
            decode_func = f"""
static char* {func_name}(void) {{
    static unsigned char {array_name}[] = {{{encoded_str}, 0x00}};
    static int _d = 0;
    if (!_d) {{
        for (int i = 0; i < {len(encoded)}; i++) {array_name}[i] ^= 0x{key:02x};
        _d = 1;
    }}
    return (char*){array_name};
}}"""
            decode_functions.append(decode_func)
            replacements.append((match.start(), match.end(), f'{func_name}()'))

        # Apply replacements in reverse order to preserve positions
        for start, end, replacement in sorted(replacements, reverse=True):
            source = source[:start] + replacement + source[end:]

        # Insert decode functions after includes
        if decode_functions:
            include_end = 0
            for m in re.finditer(r'^#include\s+[<"].*[>"]', source, re.MULTILINE):
                include_end = m.end()
            
            insert_pos = include_end + 1 if include_end > 0 else 0
            funcs_block = "\n/* string decode stubs */\n" + "\n".join(decode_functions) + "\n"
            source = source[:insert_pos] + funcs_block + source[insert_pos:]

        return source

    # ─── Transform: Variable Renaming ──────────────────────────────────────────

    def _rename_variables(self, source: str) -> str:
        """Rename local variables to random identifiers."""
        # Find local variable declarations
        # Pattern: type varname = ... or type varname;
        var_pattern = re.compile(
            r'\b(int|long|char|size_t|ssize_t|uint\d+_t|bool|float|double)\s+(\w+)\s*[=;]'
        )

        matches = list(var_pattern.finditer(source))
        if not matches:
            return source

        # Select subset to rename
        max_rename = max(1, int(len(matches) * self.intensity * 0.5))
        selected = self.rng.sample(matches, min(max_rename, len(matches)))

        for match in selected:
            old_name = match.group(2)
            
            # Skip if it's a common/important name or single char
            if len(old_name) <= 2 or old_name.startswith('_'):
                continue

            new_name = self._rand_identifier()
            # Replace all occurrences of this variable name (word boundary)
            source = re.sub(r'\b' + re.escape(old_name) + r'\b', new_name, source)

        return source

    # ─── Transform: Opaque Predicates ──────────────────────────────────────────

    def _add_opaque_predicates(self, source: str) -> str:
        """
        Add opaque predicates — conditions that always evaluate to the same value
        but are hard for static analysis to determine.
        """
        predicates = [
            # Always true: (x*x + x) is always even
            lambda v: f"(({v} * {v} + {v}) % 2 == 0)",
            # Always true: x^2 >= 0 for all integers
            lambda v: f"(({v} * {v}) >= 0)",
            # Always true: (x | 1) is always odd
            lambda v: f"(({v} | 1) & 1)",
        ]

        num_inserts = self.rng.randint(1, 3)
        
        # Find 'if' statements and wrap their bodies
        if_pattern = re.compile(r'\bif\s*\(', re.MULTILINE)
        matches = list(if_pattern.finditer(source))

        if not matches:
            return source

        selected = self.rng.sample(matches, min(num_inserts, len(matches)))

        for match in sorted(selected, key=lambda m: m.start(), reverse=True):
            var = self._rand_identifier()
            pred = self.rng.choice(predicates)
            val = self.rng.randint(1, 1000)

            # Add opaque predicate check before the if
            predicate_code = f"volatile int {var} = {val}; if ({pred(var)}) "
            source = source[:match.start()] + predicate_code + source[match.start():]

        return source

    # ─── Transform: Instruction Substitution ───────────────────────────────────

    def _substitute_instructions(self, source: str) -> str:
        """
        Replace simple operations with semantically equivalent alternatives.
        e.g., x + 1  →  x - (-1)
              x * 2  →  x << 1
              x == 0 →  !x
        """
        substitutions = [
            # x + 1 → x - (-1) or (x ^ (-1)) + 2
            (r'\b(\w+)\s*\+\s*1\b', lambda m: f'({m.group(1)} - (-1))'),
            # x * 2 → x << 1
            (r'\b(\w+)\s*\*\s*2\b', lambda m: f'({m.group(1)} << 1)'),
            # x / 2 → x >> 1 (for unsigned)
            (r'\b(\w+)\s*/\s*2\b', lambda m: f'({m.group(1)} >> 1)'),
            # x == 0 → !x
            (r'\b(\w+)\s*==\s*0\b', lambda m: f'(!{m.group(1)})'),
            # x != 0 → !!x
            (r'\b(\w+)\s*!=\s*0\b', lambda m: f'(!!{m.group(1)})'),
        ]

        # Apply a random subset of substitutions
        num_subs = max(1, int(len(substitutions) * self.intensity))
        selected = self.rng.sample(substitutions, num_subs)

        for pattern, replacement in selected:
            # Only replace a limited number of occurrences
            matches = list(re.finditer(pattern, source))
            if matches:
                # Replace the last occurrence (less likely to break things)
                match = self.rng.choice(matches)
                source = source[:match.start()] + replacement(match) + source[match.end():]

        return source

    # ─── Transform: Comment Mutation ────────────────────────────────────────────

    def _mutate_comments(self, source: str) -> str:
        """Replace or add comments with random content to change hash."""
        # Replace existing single-line comments
        def replace_comment(match):
            if self.rng.random() < 0.5:
                return f"// {self._rand_comment()}"
            return match.group(0)

        source = re.sub(r'//.*$', replace_comment, source, flags=re.MULTILINE)

        # Add random comments at blank lines
        lines = source.split('\n')
        insertions = []
        for i, line in enumerate(lines):
            if line.strip() == '' and self.rng.random() < 0.1:
                insertions.append((i, f"    // {self._rand_comment()}"))

        for pos, comment in sorted(insertions, reverse=True):
            lines.insert(pos, comment)

        return '\n'.join(lines)

    # ─── Transform: Whitespace Morphing ─────────────────────────────────────────

    def _morph_whitespace(self, source: str) -> str:
        """Add/remove whitespace to change file hash without affecting semantics."""
        lines = source.split('\n')
        result = []

        for line in lines:
            # Randomly add trailing spaces
            if self.rng.random() < 0.1:
                line = line + ' ' * self.rng.randint(1, 4)

            # Randomly add blank lines
            if self.rng.random() < 0.03:
                result.append('')

            result.append(line)

        return '\n'.join(result)

    # ─── Helpers ───────────────────────────────────────────────────────────────

    def _rand_identifier(self, min_len: int = 3, max_len: int = 8) -> str:
        """Generate a random C identifier."""
        prefix = self.rng.choice(['_', '__', 'x_', 'm_', 'p_', 'v_', 'fn_', 'cb_'])
        length = self.rng.randint(min_len, max_len)
        suffix = ''.join(self.rng.choices(string.ascii_lowercase + string.digits, k=length))
        return prefix + suffix

    def _rand_comment(self) -> str:
        """Generate a random but plausible-looking code comment."""
        comments = [
            "buffer allocation", "align to boundary", "skip null check",
            "fallthrough intended", "see RFC for details", "platform specific",
            "temporary workaround", "optimization hint", "cache line padding",
            "mutex guard scope", "cleanup handler", "validate input range",
            "endianness conversion", "saturation arithmetic", "overflow guard",
            "memory fence", "compiler barrier", "inline expansion hint",
            "register pressure reduction", "branch prediction hint",
        ]
        return self.rng.choice(comments)
