from pathlib import Path

from conan import ConanFile
from conan.errors import ConanInvalidConfiguration
from conan.tools.files import check_sha256, copy, download
from conan.tools.layout import basic_layout


class ProtonWfpCallout(ConanFile):
    name = "proton-wfp-callout"
    version = "5.1.10"
    package_type = "application"
    settings = "os", "arch"
    license = "GPL-3.0"
    homepage = "https://github.com/ProtonVPN/win-app"

    def layout(self):
        basic_layout(self)

    def validate(self):
        if self.settings.os != "Windows" or self.settings.arch != "x86_64":
            raise ConanInvalidConfiguration(f"{self.name} targets Windows x86_64 only")

    def source(self):
        source = self.conan_data["sources"][str(self.version)]
        url = source["raw_url"]
        driver = Path(self.source_folder, "driver")
        notices = Path(self.source_folder, "notices")
        driver.mkdir(exist_ok=True)
        notices.mkdir(exist_ok=True)

        for name, hashes in source["files"].items():
            file = driver / name
            download(self, f'{url}/{source["driver_path"]}/{name}', str(file), sha256=hashes["sha256"])
            if "windows_sha256" in hashes:
                file.write_bytes(file.read_bytes().replace(b"\n", b"\r\n"))
                check_sha256(self, str(file), hashes["windows_sha256"])

        for name, sha256 in source["notices"].items():
            download(self, f"{url}/{name}", str(notices / name), sha256=sha256)

    def package(self):
        licenses = str(Path(self.package_folder, "licenses"))
        copy(self, "*", src=str(Path(self.source_folder, "driver")),
             dst=str(Path(self.package_folder, "bin")))
        copy(self, "*", src=str(Path(self.source_folder, "notices")), dst=licenses)
        copy(self, "conandata.yml", src=self.recipe_folder, dst=licenses)

    def package_info(self):
        binaries = Path(self.package_folder, "bin")
        self.cpp_info.includedirs = []
        self.cpp_info.libdirs = []
        self.cpp_info.exe = True
        self.cpp_info.location = str(binaries / "ProtonVPN.CalloutDriver.sys")
        self.cpp_info.set_property("cmake_target_name", "protonvpn::wfp-callout")
        self.cpp_info.set_property("cmake_extra_variables", {
            "PROTON_WFP_CALLOUT_BIN": binaries.as_posix(),
            "PROTON_WFP_CALLOUT_LICENSES": Path(self.package_folder, "licenses").as_posix()
        })
