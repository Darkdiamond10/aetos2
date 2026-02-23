"""
AETOS C2 — On-The-Fly Compiler
────────────────────────────────
Compiles transformed source code into unique native binaries.
Each compilation produces a binary with a distinct hash.
"""

import os
import hashlib
import subprocess
import tempfile
import shutil
import time
from pathlib import Path
from typing import Optional, Tuple, List

import config


class OnTheFlyCompiler:
    """
    Compiles C/C++ source code into native Linux ELF binaries.
    Applies anti-analysis compiler flags and strips debug information.
    """

    def __init__(self, compiler: str = None, extra_flags: List[str] = None):
        self.compiler = compiler or config.METAMORPHIC_COMPILER
        self.base_flags = list(config.METAMORPHIC_COMPILER_FLAGS)
        if extra_flags:
            self.base_flags.extend(extra_flags)
        
        self._last_compile_time_ms: int = 0
        self._last_binary_hash: str = ""

    @property
    def last_compile_time_ms(self) -> int:
        return self._last_compile_time_ms

    @property
    def last_binary_hash(self) -> str:
        return self._last_binary_hash

    def compile_source(
        self,
        source_code: str,
        output_path: str = None,
        language: str = "c",
        additional_flags: List[str] = None,
        additional_libs: List[str] = None,
        include_dirs: List[str] = None,
    ) -> Tuple[Optional[bytes], str]:
        """
        Compile source code into a native binary.
        
        Args:
            source_code:      The C/C++ source code string
            output_path:      Optional path to save the binary (temp if None)
            language:         "c" or "c++" (affects compiler selection)
            additional_flags: Extra compiler flags
            additional_libs:  Libraries to link (-l flags)
            include_dirs:     Include directories (-I flags)
            
        Returns:
            Tuple of (binary_bytes, sha256_hash) or (None, error_message)
        """
        start_time = time.monotonic()

        # Create a temporary build workspace
        build_dir = tempfile.mkdtemp(prefix="aetos_build_")

        try:
            # Determine file extension and compiler
            ext = ".cpp" if language == "c++" else ".c"
            compiler = self.compiler
            if language == "c++" and compiler == "gcc":
                compiler = "g++"

            # Write source to temporary file
            source_file = os.path.join(build_dir, f"module{ext}")
            with open(source_file, 'w') as f:
                f.write(source_code)

            # Determine output path
            if output_path is None:
                output_file = os.path.join(build_dir, "module.bin")
            else:
                output_file = output_path

            # Build compilation command
            cmd = [compiler]
            cmd.extend(self.base_flags)

            if additional_flags:
                cmd.extend(additional_flags)

            if include_dirs:
                for d in include_dirs:
                    cmd.extend(['-I', d])

            cmd.extend(['-o', output_file, source_file])

            if additional_libs:
                for lib in additional_libs:
                    cmd.append(f'-l{lib}')

            # Execute compilation
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=config.COMPILATION_TIMEOUT,
                cwd=build_dir,
            )

            if result.returncode != 0:
                error = f"Compilation failed:\n{result.stderr}"
                return None, error

            # Read the compiled binary
            with open(output_file, 'rb') as f:
                binary_data = f.read()

            # Post-processing: additional stripping
            self._strip_binary(output_file)

            # Re-read after stripping
            with open(output_file, 'rb') as f:
                binary_data = f.read()

            # Compute hash
            binary_hash = hashlib.sha256(binary_data).hexdigest()

            # Record stats
            elapsed = time.monotonic() - start_time
            self._last_compile_time_ms = int(elapsed * 1000)
            self._last_binary_hash = binary_hash

            return binary_data, binary_hash

        except subprocess.TimeoutExpired:
            return None, f"Compilation timed out after {config.COMPILATION_TIMEOUT}s"
        except Exception as e:
            return None, f"Compilation error: {str(e)}"
        finally:
            # Secure cleanup: overwrite and remove temporary files
            self._secure_cleanup(build_dir)

    def compile_multi_file(
        self,
        source_files: dict,
        output_path: str = None,
        language: str = "c",
        additional_flags: List[str] = None,
        additional_libs: List[str] = None,
    ) -> Tuple[Optional[bytes], str]:
        """
        Compile multiple source files into a single binary.
        
        Args:
            source_files: Dict of {filename: source_code}
            
        Returns:
            Tuple of (binary_bytes, sha256_hash) or (None, error_message)
        """
        start_time = time.monotonic()
        build_dir = tempfile.mkdtemp(prefix="aetos_build_")

        try:
            compiler = self.compiler
            if language == "c++" and compiler == "gcc":
                compiler = "g++"

            # Write all source files
            file_paths = []
            for filename, source_code in source_files.items():
                filepath = os.path.join(build_dir, filename)
                os.makedirs(os.path.dirname(filepath), exist_ok=True)
                with open(filepath, 'w') as f:
                    f.write(source_code)
                
                # Only compile .c/.cpp files, not headers
                if filename.endswith(('.c', '.cpp')):
                    file_paths.append(filepath)

            output_file = output_path or os.path.join(build_dir, "module.bin")

            cmd = [compiler]
            cmd.extend(self.base_flags)
            if additional_flags:
                cmd.extend(additional_flags)
            cmd.extend(['-I', build_dir])
            cmd.extend(['-o', output_file])
            cmd.extend(file_paths)
            if additional_libs:
                for lib in additional_libs:
                    cmd.append(f'-l{lib}')

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=config.COMPILATION_TIMEOUT,
                cwd=build_dir,
            )

            if result.returncode != 0:
                return None, f"Compilation failed:\n{result.stderr}"

            self._strip_binary(output_file)

            with open(output_file, 'rb') as f:
                binary_data = f.read()

            binary_hash = hashlib.sha256(binary_data).hexdigest()
            
            elapsed = time.monotonic() - start_time
            self._last_compile_time_ms = int(elapsed * 1000)
            self._last_binary_hash = binary_hash

            return binary_data, binary_hash

        except subprocess.TimeoutExpired:
            return None, f"Compilation timed out"
        except Exception as e:
            return None, f"Compilation error: {str(e)}"
        finally:
            self._secure_cleanup(build_dir)

    def _strip_binary(self, binary_path: str):
        """Apply aggressive stripping to remove all non-essential data."""
        strip_commands = [
            ['strip', '--strip-all', binary_path],
            [
                'objcopy',
                '--remove-section=.comment',
                '--remove-section=.note',
                '--remove-section=.note.ABI-tag',
                '--remove-section=.note.gnu.build-id',
                '--remove-section=.gnu.hash',
                binary_path,
            ],
        ]

        for cmd in strip_commands:
            try:
                subprocess.run(cmd, capture_output=True, timeout=10)
            except (subprocess.TimeoutExpired, FileNotFoundError):
                pass

    def _secure_cleanup(self, directory: str):
        """Securely remove the build directory and its contents."""
        try:
            # Overwrite all files with random data before deletion
            for root, dirs, files in os.walk(directory):
                for fname in files:
                    fpath = os.path.join(root, fname)
                    try:
                        size = os.path.getsize(fpath)
                        with open(fpath, 'wb') as f:
                            f.write(os.urandom(size))
                    except Exception:
                        pass
            
            shutil.rmtree(directory, ignore_errors=True)
        except Exception:
            pass

    def verify_compiler(self) -> bool:
        """Check that the configured compiler is available."""
        try:
            result = subprocess.run(
                [self.compiler, '--version'],
                capture_output=True,
                text=True,
                timeout=5,
            )
            return result.returncode == 0
        except Exception:
            return False
