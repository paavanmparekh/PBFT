# Start multiple node processes in separate PowerShell windows for local testing.
# Usage:
#   .\start_nodes.ps1 -Start 1 -End 7
# Defaults to nodes 1..7 (7 nodes) if no parameters provided.
param(
    [int]$Start = 1,
    [int]$End = 7
)

$repoRoot = (Get-Location).Path
# Change this if your node command is in a different folder. Many projects use cmd/node.
$nodeCmd = "./cmd/node"

for ($i = $Start; $i -le $End; $i++) {
    $args = "$i"
    Write-Host "Starting node $i"
    Start-Process -FilePath "powershell.exe" -ArgumentList "-NoExit","-Command","cd `"$repoRoot`"; go run $nodeCmd $args" -WindowStyle Normal
}

Write-Host "Launched nodes $Start..$End"