from conan import ConanFile
from conan.tools.layout import basic_layout
from conan.errors import ConanInvalidConfiguration
from conan.tools.files import get, copy, chdir, load, patch, unzip
from conan.tools.gnu import AutotoolsToolchain

import io
import json
import os
import sys

class AwgWindows(ConanFile):
    name = "awg-windows"
    version = "3.1.20260814"
    settings = "os", "arch"

    @property
    def _goarm(self):
        return {
            "armv5el": "5",
            "armv5hf": "5",
            "armv6": "6",
            "armv7": "7",
            "armv7hf": "7",
            "armv7s": "7",
            "armv7k": "7",
        }.get(str(self.settings.arch))
    
    @property
    def _goarch(self):
        return {
            "x86": "386",
            "x86_64": "amd64",
            "armv5el": "arm",
            "armv5hf": "arm",
            "armv6": "arm",
            "armv7": "arm",
            "armv7hf": "arm",
            "armv7s": "arm",
            "armv7k": "arm",
            "armv8": "arm64",
            "armv8_32": "arm64",
            "armv8.3": "arm64",
            "arm64ec": "arm64"
        }.get(str(self.settings.arch))

    def layout(self):
        basic_layout(self)

    def validate(self):
        if not str(self.settings.os).startswith("Windows"):
            raise ConanInvalidConfiguration(
                f"{self.name} v{self.version} is to be used on Windows only!"
            )
        if not self._goarch:
            raise ConanInvalidConfiguration(
                f"{self.name} v{self.version} does not support {self.settings.arch} architecture"
            )

    def build_requirements(self):
        self.tool_requires("mingw-builds/15.1.0")
        self.tool_requires("go/1.27.1")

    def requirements(self):
        self.requires("wintun/[*]")

    def export_sources(self):
        direct_sources = os.path.join(self.recipe_folder, "..", "windows-direct")
        direct_destination = os.path.join(self.export_sources_folder, "windows-direct")
        copy(self, "*.go", direct_sources, direct_destination, excludes="*_test.go")
        copy(self, "go.*", direct_sources, direct_destination)
        copy(self, "wintun_status.go", self.recipe_folder, os.path.join(self.export_sources_folder, "ringlogger"))
        copy(self, "wintun_status_test.go", self.recipe_folder, os.path.join(self.export_sources_folder, "services"))
        copy(self, "*.patch", os.path.join(self.recipe_folder, "patches"),
             os.path.join(self.export_sources_folder, "patches"))

    def source(self):
        get(self, f"https://github.com/amnezia-vpn/amneziawg-windows/archive/refs/tags/v{self.version}.zip",
            sha256="d941861e3c0fada70b6b66b08aad4c77098d612aa11dd41b8ad70dd8afa6c61b", strip_root=True)

    def generate(self):
        tc = AutotoolsToolchain(self)
        tc.extra_cflags = [
            "-Wall",
            "-Wno-unused-function",
            "-Wno-switch",
            "-DWINVER=0x0601"
        ]
        tc.extra_ldflags = [ 
            "-Wl,--dynamicbase",
            "-Wl,--nxcompat",
            "-Wl,--export-all-symbols",
            "-Wl,--high-entropy-va"
        ]
        env = tc.environment()
        env.define("GOOS", "windows")
        if self._goarm:
            env.define("GOARM", self._goarm)
        env.define("GOARCH", self._goarch)
        env.define("CGO_ENABLED", "1")
        env.define("CGO_LDFLAGS", tc.ldflags)
        env.define("CGO_CFLAGS", tc.cflags)
        tc.generate(env)

    def _stage_awg_go(self):
        name = "github.com/amnezia-vpn/amneziawg-go/v3"
        sums = load(self, "go.sum").splitlines()
        output = io.StringIO()
        self.run(f"go mod download -json {name}", stdout=output)
        module = json.loads(output.getvalue())
        version = module["Version"]
        if (module["Path"] != name or version != f"v{self.version}"
                or f"{name} {version} {module['Sum']}" not in sums
                or f"{name} {version}/go.mod {module['GoModSum']}" not in sums):
            raise ConanInvalidConfiguration("Unexpected AmneziaWG Go dependency")

        unzip(self, module["Zip"], destination=self.source_folder)
        os.rename(f"{name}@{version}", "awg-go")
        patch(self, base_path="awg-go", patch_file="patches/transport-padding.patch", strip=1)
        if self.settings_build.os == "Windows" and self.settings_build.arch == self.settings.arch:
            with chdir(self, "awg-go"):
                self.run('go test -v -mod=readonly -count=1 -timeout=2m '
                         '-run "^TestFirstPacketUsesConfiguredTransportPadding$" ./device',
                         stdout=sys.stderr)
        self.run(f"go mod edit -replace={name}=./awg-go")

    def build(self):
        with chdir(self, self.source_folder):
            module_mode = ""
            if self._goarch == "amd64":
                self._stage_awg_go()
                patch(self, patch_file="patches/wintun-status.patch", strip=1)
                if self.settings_build.os == "Windows" and self.settings_build.arch == self.settings.arch:
                    self.run("go test -v -mod=readonly -count=1 -timeout=1m ./services/errors.go ./services/wintun_status_test.go",
                             stdout=sys.stderr)
                patch(self, patch_file="patches/windows-direct.patch", strip=1)
                self.run("go mod edit -require=amnezia.local/windows-direct@v0.0.0 "
                         "-replace=amnezia.local/windows-direct=./windows-direct")
                module_mode = "-mod=mod "
            self.run(f'go build {module_mode}-buildmode c-shared -ldflags="-w -s" -trimpath -v -o "{os.path.join(self.build_folder, "tunnel.dll")}"')

    def package(self):
        copy(self, "tunnel.dll", src=self.build_folder, dst=os.path.join(self.package_folder, "bin"))

    def package_info(self):
        self.cpp_info.exe = True
        self.cpp_info.location = os.path.join(self.package_folder, "bin", "tunnel.dll")
        self.cpp_info.set_property("cmake_target_name", "amnezia::awg-windows")
