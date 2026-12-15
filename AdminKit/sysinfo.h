#pragma once

#include <QString>

namespace SysInfo {

// Collects a human-readable report of the current token / groups /
// integrity / OS / UAC state. Pure data, no UI.
QString buildReport();

// true if the current token carries BUILTIN\Administrators as enabled.
bool isElevated();

// integrity level as a short string: "High", "Medium", "Low", "System", "?".
QString integrityLevel();

} // namespace SysInfo