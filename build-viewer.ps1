# Builds only AppSandbox.exe (main window, API and viewer). Everything else comes from the official release.
# appsandbox_core is built as well, but only for its import library; the official DLL is the one that runs.
# Pass -Official <unpacked release folder> to also assemble a runnable copy in bin\AppSandbox-viewer.
# Pass -Installer <official release zip> to make bin\installer\AppSandbox-<version>-setup.exe (needs Inno Setup 6).
param([string]$Official, [string]$Installer)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$msbuild = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -find 'MSBuild\**\Bin\amd64\MSBuild.exe' | Select-Object -First 1
if (-not $msbuild) { throw 'The Visual Studio C++ build tools were not found.' }

# The projects ask for v143. Use the newest toolset that is installed when v143 is not.
$vs = & $vswhere -latest -products * -property installationPath
$sets = Get-ChildItem "$vs\MSBuild\Microsoft\VC\*\Platforms\x64\PlatformToolsets\v14*" -Directory | ForEach-Object Name | Sort-Object -Unique
$toolset = if ($sets -contains 'v143') { 'v143' } else { $sets | Select-Object -Last 1 }
if (-not $toolset) { throw 'No C++ platform toolset was found.' }

foreach ($project in 'AppSandboxCore', 'AppSandbox') {
    & $msbuild "$root\$project.vcxproj" /nologo /m /v:minimal /p:Configuration=Release /p:Platform=x64 `
        "/p:SolutionDir=$root\" "/p:PlatformToolset=$toolset" /p:PostBuildEventUseInBuild=false
    if ($LASTEXITCODE) { throw "$project failed to build." }
}

# Package: the official release with this AppSandbox.exe and web folder on top.
if ($Official) {
    if (-not (Test-Path "$Official\appsandbox_core.dll")) { throw "No App Sandbox release in $Official." }
    $package = "$root\bin\AppSandbox-viewer"
    robocopy $Official $package /E /XF AppSandbox.exe appsandbox.log /XD web /NJH /NJS /NDL /NFL | Out-Null
    if ($LASTEXITCODE -ge 8) { throw 'Copying the official release failed.' }
    robocopy "$root\web" "$package\web" /MIR /NJH /NJS /NDL /NFL | Out-Null
    if ($LASTEXITCODE -ge 8) { throw 'Copying the web folder failed.' }
    Copy-Item "$root\bin\Release\AppSandbox.exe" $package -Force
    "Packaged: $package"
}

# Installer: the same contents, but from the untouched zip, without files App Sandbox wrote while running.
if ($Installer) {
    $iscc = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe"
    if (-not (Test-Path $iscc)) { throw 'Inno Setup 6 was not found.' }
    $stage = "$root\bin\installer-stage"
    if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
    Expand-Archive $Installer $stage
    if (-not (Test-Path "$stage\appsandbox_core.dll")) { throw "No App Sandbox release in $Installer." }
    robocopy "$root\web" "$stage\web" /MIR /NJH /NJS /NDL /NFL | Out-Null
    if ($LASTEXITCODE -ge 8) { throw 'Copying the web folder failed.' }
    Copy-Item "$root\bin\Release\AppSandbox.exe", "$root\LICENSE", "$root\THIRD-PARTY-NOTICES.md" $stage -Force
    $version = (Get-Item "$stage\AppSandbox.exe").VersionInfo.FileVersionRaw
    if ($version -ne (Get-Item "$stage\appsandbox_core.dll").VersionInfo.FileVersionRaw) { throw 'The release and this source have different versions.' }
    & $iscc /Qp "/DStage=$stage" "/DAppVer=$version" "/O$root\bin\installer" "$root\installer\AppSandbox.iss"
    if ($LASTEXITCODE) { throw 'Building the installer failed.' }
    "Installer: $root\bin\installer"
}
exit 0
