[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$workspace = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$sourceRoot = (Resolve-Path -LiteralPath (Join-Path $workspace 'results\ioc')).Path
$archiveParent = [System.IO.Path]::GetFullPath((Join-Path $workspace 'results\ioc_archive'))
$archiveRoot = [System.IO.Path]::GetFullPath((Join-Path $archiveParent 'rsa_pre_live_20261114'))
$inventoryPath = Join-Path $sourceRoot 'artifact_inventory.json'

$groups = [ordered]@{
    'v1' = @(
        'rsa_ioc_full_20261114_v1',
        'rsa_vt_dry_run_full_20261114_v1',
        'rsa_vt_dry_run_full_20261114_v2',
        'rsa_ioc_graph_delta_full_20261114_v1'
    )
    'v2' = @(
        'rsa_ioc_full_20261114_v2',
        'rsa_vt_dry_run_full_20261114_v3',
        'rsa_vt_dry_run_full_20261114_v4',
        'rsa_ioc_graph_delta_full_20261114_v2'
    )
}
$approved = @($groups.Values | ForEach-Object { $_ })

function Assert-WithinWorkspace([string]$Path) {
    $full = [System.IO.Path]::GetFullPath($Path)
    if (-not $full.StartsWith($workspace + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Path escapes workspace: $full"
    }
    return $full
}

function Get-DirectoryLedger([string]$Directory) {
    $resolved = (Resolve-Path -LiteralPath $Directory).Path
    $files = @()
    foreach ($file in (Get-ChildItem -LiteralPath $resolved -File -Recurse | Sort-Object FullName)) {
        $relative = $file.FullName.Substring($resolved.Length).TrimStart('\').Replace('\', '/')
        $files += [pscustomobject][ordered]@{
            relative_path = $relative
            size_bytes = [int64]$file.Length
            sha256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        }
    }
    return $files
}

function Get-TreeHash($Files) {
    $builder = [System.Text.StringBuilder]::new()
    foreach ($file in $Files) {
        [void]$builder.Append($file.relative_path).Append("`0").Append($file.sha256).Append("`n")
    }
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($builder.ToString())
    $algorithm = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = $algorithm.ComputeHash($bytes) } finally { $algorithm.Dispose() }
    return (($hash | ForEach-Object { $_.ToString('x2') }) -join '')
}

if (-not (Test-Path -LiteralPath $inventoryPath -PathType Leaf)) {
    throw "Missing audit inventory: $inventoryPath"
}
if (Test-Path -LiteralPath $archiveRoot) {
    throw "Archive destination already exists: $archiveRoot"
}
Assert-WithinWorkspace $sourceRoot | Out-Null
Assert-WithinWorkspace $archiveParent | Out-Null
Assert-WithinWorkspace $archiveRoot | Out-Null

$inventory = Get-Content -LiteralPath $inventoryPath -Raw | ConvertFrom-Json
$inventoryByFolder = @{}
foreach ($item in $inventory.artifacts) { $inventoryByFolder[$item.folder] = $item }

$preMove = [ordered]@{}
$totalBytes = [int64]0
foreach ($groupName in $groups.Keys) {
    foreach ($name in $groups[$groupName]) {
        if (-not $inventoryByFolder.ContainsKey($name)) { throw "Inventory missing approved folder: $name" }
        if ($inventoryByFolder[$name].decision -ne 'ARCHIVE_CANDIDATE') {
            throw "Folder is not ARCHIVE_CANDIDATE: $name"
        }
        $source = Join-Path $sourceRoot $name
        if (-not (Test-Path -LiteralPath $source -PathType Container)) { throw "Missing source folder: $source" }
        $resolvedSource = (Resolve-Path -LiteralPath $source).Path
        if ([System.IO.Path]::GetDirectoryName($resolvedSource) -ne $sourceRoot) {
            throw "Source is not a direct child of results/ioc: $resolvedSource"
        }
        $destination = Assert-WithinWorkspace (Join-Path $archiveRoot $name)
        if (Test-Path -LiteralPath $destination) { throw "Destination collision: $destination" }
        $files = @(Get-DirectoryLedger $resolvedSource)
        if ($files.Count -eq 0) { throw "Refusing to archive empty directory: $name" }
        $size = [int64](($files | Measure-Object -Property size_bytes -Sum).Sum)
        $totalBytes += $size
        $preMove[$name] = [ordered]@{
            dependency_group = $groupName
            old_path = "results/ioc/$name"
            new_path = "results/ioc_archive/rsa_pre_live_20261114/$name"
            size_bytes = $size
            file_count = $files.Count
            tree_sha256 = Get-TreeHash $files
            files = $files
            dependencies = @($inventoryByFolder[$name].dependencies)
            reverse_dependencies = @($inventoryByFolder[$name].reverse_dependencies)
        }
    }
}
if ($preMove.Count -ne 8 -or (@($preMove.Keys | Sort-Object) -join '|') -ne (@($approved | Sort-Object) -join '|')) {
    throw 'Approved source set does not exactly match the eight audited directories.'
}
if ($totalBytes -ne [int64]$inventory.summary.archive_relocatable_bytes) {
    throw "Size mismatch against audit inventory: $totalBytes"
}

$activeNames = @(
    'rsa_ioc_full_20261114_v3',
    'rsa_vt_live_full_20261114T074114Z',
    'rsa_ioc_graph_delta_live_20261114T074114Z'
)
$activeBefore = [ordered]@{}
foreach ($name in $activeNames) {
    $activeFiles = @(Get-DirectoryLedger (Join-Path $sourceRoot $name))
    $activeBefore[$name] = Get-TreeHash $activeFiles
}

New-Item -ItemType Directory -Path $archiveRoot -Force | Out-Null
$moved = [System.Collections.Generic.List[string]]::new()
try {
    foreach ($groupName in $groups.Keys) {
        foreach ($name in $groups[$groupName]) {
            $source = Join-Path $sourceRoot $name
            $destination = Join-Path $archiveRoot $name
            Move-Item -LiteralPath $source -Destination $destination
            $moved.Add($name)
        }
    }

    $archiveEntries = @()
    foreach ($name in $approved) {
        $destination = Join-Path $archiveRoot $name
        if (-not (Test-Path -LiteralPath $destination -PathType Container)) { throw "Missing moved folder: $name" }
        if (Test-Path -LiteralPath (Join-Path $sourceRoot $name)) { throw "Source still exists after move: $name" }
        $afterFiles = @(Get-DirectoryLedger $destination)
        $beforeFiles = @($preMove[$name].files)
        $beforeMap = @{}; foreach ($file in $beforeFiles) { $beforeMap[$file.relative_path] = $file }
        $afterMap = @{}; foreach ($file in $afterFiles) { $afterMap[$file.relative_path] = $file }
        if ($beforeMap.Count -ne $afterMap.Count) { throw "File count mismatch after move: $name" }
        $fileChecks = @()
        foreach ($relative in ($beforeMap.Keys | Sort-Object)) {
            if (-not $afterMap.ContainsKey($relative)) { throw "Missing archived file: $name/$relative" }
            $match = $beforeMap[$relative].sha256 -eq $afterMap[$relative].sha256 -and $beforeMap[$relative].size_bytes -eq $afterMap[$relative].size_bytes
            if (-not $match) { throw "Integrity mismatch after move: $name/$relative" }
            $fileChecks += [ordered]@{
                relative_path = $relative
                size_bytes = $beforeMap[$relative].size_bytes
                sha256_before = $beforeMap[$relative].sha256
                sha256_after = $afterMap[$relative].sha256
                match = $true
            }
        }
        $afterTree = Get-TreeHash $afterFiles
        if ($afterTree -ne $preMove[$name].tree_sha256) { throw "Tree hash mismatch after move: $name" }
        $archiveEntries += [ordered]@{
            folder = $name
            dependency_group = $preMove[$name].dependency_group
            old_path = $preMove[$name].old_path
            new_path = $preMove[$name].new_path
            reason = 'Superseded validated pre-live RSA artifact; archived as an intact dependency group after explicit approval.'
            size_bytes = $preMove[$name].size_bytes
            file_count = $preMove[$name].file_count
            tree_sha256_before = $preMove[$name].tree_sha256
            tree_sha256_after = $afterTree
            integrity_match = $true
            dependencies = $preMove[$name].dependencies
            reverse_dependencies = $preMove[$name].reverse_dependencies
            files = $fileChecks
        }
    }

    $activeChecks = @()
    foreach ($name in $activeNames) {
        $activeAfter = Get-TreeHash @(Get-DirectoryLedger (Join-Path $sourceRoot $name))
        if ($activeAfter -ne $activeBefore[$name]) { throw "Active artifact changed during archive: $name" }
        $activeChecks += [ordered]@{ folder = $name; tree_sha256_before = $activeBefore[$name]; tree_sha256_after = $activeAfter; unchanged = $true }
    }

    $manifest = [ordered]@{
        schema_version = 'ioc_archive_manifest_v1'
        created_at_utc = [DateTime]::UtcNow.ToString('o')
        git = [ordered]@{
            branch = (& git branch --show-current).Trim()
            commit = (& git rev-parse HEAD).Trim()
            working_tree_dirty = [bool]((& git status --porcelain).Count -gt 0)
        }
        source_root = 'results/ioc'
        archive_root = 'results/ioc_archive/rsa_pre_live_20261114'
        reason = 'Phase B archive cleanup approved for the eight audited RSA v1/v2 pre-live directories.'
        move_semantics = 'Same-volume directory move; historical manifests and traces were not modified.'
        historical_path_compatibility = 'Embedded results/ioc paths remain immutable provenance. Use old_path/new_path mappings in this sidecar and pass archived paths explicitly to validators.'
        directory_count = $archiveEntries.Count
        total_size_bytes = $totalBytes
        all_files_match = $true
        moved_directories = $archiveEntries
        active_artifacts = $activeChecks
        validation_status = 'pending_post_archive_validation'
    }
    $manifestPath = Join-Path $archiveRoot 'archive_manifest.json'
    $manifest | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $manifestPath -Encoding utf8
    [ordered]@{ moved_directory_count = $archiveEntries.Count; total_size_bytes = $totalBytes; all_files_match = $true; archive_manifest = $manifestPath } | ConvertTo-Json
}
catch {
    $rollbackNames = @($moved)
    [array]::Reverse($rollbackNames)
    foreach ($name in $rollbackNames) {
        $destination = Join-Path $archiveRoot $name
        $source = Join-Path $sourceRoot $name
        if ((Test-Path -LiteralPath $destination) -and -not (Test-Path -LiteralPath $source)) {
            Move-Item -LiteralPath $destination -Destination $source
        }
    }
    throw
}
