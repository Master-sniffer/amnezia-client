import shutil
import subprocess
import sys
from pathlib import Path

from conan import ConanFile
from conan.errors import ConanInvalidConfiguration
from conan.tools.env import Environment
from conan.tools.files import apply_conandata_patches, copy, export_conandata_patches, get
from conan.tools.layout import basic_layout


class AmneziaBox(ConanFile):
    name = "amnezia-box"
    version = "1.260910.0"
    package_type = "application"
    settings = "os", "arch"
    license = "GPL-3.0-or-later"
    homepage = "https://github.com/amnezia-vpn/amnezia-box"

    _executable = "amnezia-include-box.exe"
    _tags = "with_awg,with_gvisor"
    _entry_point = "./cmd/sing-box"

    def layout(self):
        basic_layout(self)

    def validate(self):
        if self.settings.os != "Windows" or self.settings.arch != "x86_64":
            raise ConanInvalidConfiguration(f"{self.name} targets Windows x86_64 only")

    def validate_build(self):
        build_os = str(self.settings_build.os)
        if build_os not in ("Linux", "Windows") or self.settings_build.arch != "x86_64":
            raise ConanInvalidConfiguration(f"{self.name} builds on Linux or Windows x86_64 only")

    def requirements(self):
        self.requires("wintun/0.14.1", run=True)

    def export_sources(self):
        export_conandata_patches(self)

    def source(self):
        for name, archive in self.conan_data["sources"][str(self.version)].items():
            get(self, url=archive["url"], sha256=archive["sha256"], filename=f"{name}.tar.gz",
                destination=str(Path(self.source_folder, name)), strip_root=True)
        apply_conandata_patches(self)

    def build(self):
        build_os = str(self.settings_build.os)
        toolchain = Path(self.build_folder, "go")
        get(self, **self.conan_data["toolchain"][build_os], destination=str(toolchain),
            strip_root=True, keep_permissions=True)
        go = toolchain / "bin" / ("go.exe" if build_os == "Windows" else "go")
        source = Path(self.source_folder, "box")
        executable = Path(self.build_folder, "bin", self._executable)
        executable.parent.mkdir(parents=True, exist_ok=True)

        env = Environment()
        env.define("GOROOT", str(toolchain))
        env.define("GOPATH", str(Path(self.build_folder, "gopath")))
        env.define("GOMODCACHE", str(Path(self.build_folder, "gopath", "pkg", "mod")))
        env.define("GOCACHE", str(Path(self.build_folder, "gocache")))
        env.define("GOTOOLCHAIN", "local")
        env.define("GOTELEMETRY", "off")
        env.define("GOENV", "off")
        env.define("GOFLAGS", "")
        env.define("GOEXPERIMENT", "")
        env.define("GOWORK", "off")
        env.define("GOOS", "windows")
        env.define("GOARCH", "amd64")
        env.define("GOAMD64", "v1")
        env.define("CGO_ENABLED", "0")

        revision = self.conan_data["sources"][str(self.version)]["box"]["commit"][:8]
        ldflags = f"-X github.com/sagernet/sing-box/constant.Version=amnezia-include-ale-{revision} -buildid="
        with env.vars(self).apply():
            subprocess.run(
                [str(go), "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
                 "-tags", self._tags, "-ldflags", ldflags, "-o", str(executable), self._entry_point],
                cwd=source, check=True, stdout=sys.stderr,
            )
            subprocess.run([str(go), "mod", "verify"], cwd=source, check=True, stdout=sys.stderr)
            self._collect_notices(go, source)

    def _collect_notices(self, go, source):
        template = (
            r'{{with .Module}}{{.Path}}{{"\t"}}{{.Dir}}{{else}}go{{"\t"}}{{end}}'
            r'{{"\t"}}{{.Dir}}'
        )
        packages = subprocess.check_output(
            [str(go), "list", "-mod=readonly", "-buildvcs=false", "-deps", "-tags", self._tags, "-f", template, self._entry_point],
            cwd=source, encoding="utf-8",
        )
        directories = set()
        for package in packages.splitlines():
            module, module_root, package_dir = package.split("\t")
            root = Path(module_root) if module_root else go.parent.parent
            relative = Path(package_dir).relative_to(root)
            for path in (relative, *relative.parents):
                directories.add((module, root, path))

        licenses = Path(self.build_folder, "licenses")
        notice_names = ("LICENSE", "COPYING", "NOTICE", "COPYRIGHT", "PATENTS")
        for module, root, relative in sorted(directories):
            destination = licenses / module / relative
            for file in (root / relative).iterdir():
                if file.is_file() and file.name.upper().startswith(notice_names):
                    destination.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(file, destination / file.name)

    def package(self):
        licenses = str(Path(self.package_folder, "licenses"))
        copy(self, self._executable, src=str(Path(self.build_folder, "bin")),
             dst=str(Path(self.package_folder, "bin")))
        copy(self, "*", src=str(Path(self.build_folder, "licenses")), dst=licenses)
        copy(self, "conandata.yml", src=self.recipe_folder, dst=licenses)
        copy(self, "*.patch", src=str(Path(self.export_sources_folder, "patches")),
             dst=str(Path(licenses, "patches")))
        copy(self, "go.sum", src=str(Path(self.source_folder, "box")), dst=licenses)

    def package_info(self):
        executable = Path(self.package_folder, "bin", self._executable)
        self.cpp_info.includedirs = []
        self.cpp_info.libdirs = []
        self.cpp_info.exe = True
        self.cpp_info.location = str(executable)
        self.cpp_info.set_property("cmake_target_name", "amnezia::box")
        self.cpp_info.set_property("cmake_extra_variables", {
            "AMNEZIA_BOX_BIN": executable.as_posix(),
            "AMNEZIA_BOX_LICENSES": Path(self.package_folder, "licenses").as_posix()
        })
