#pragma once

#include <filesystem>

namespace ifw
{
    bool attachPackage(const std::filesystem::path &bootstrap, const std::filesystem::path &payload);
    bool extractPackage(const std::filesystem::path &path);
    bool matchesPackage(const std::filesystem::path &path);
    bool hasPackage();
}
