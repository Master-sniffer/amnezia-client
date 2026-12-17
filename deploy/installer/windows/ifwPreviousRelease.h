#pragma once

#include <filesystem>

namespace ifw
{
    bool hasKnownPreviousRelease(const std::filesystem::path &root);
    bool canRemovePreviousRelease(const std::filesystem::path &root);
    bool stagePreviousRelease(const std::filesystem::path &installerPath, const std::filesystem::path &destination);
    bool isKnownPreviousPackage(const std::filesystem::path &package);
}
