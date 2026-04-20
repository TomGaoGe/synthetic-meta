PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATA_DIR="$PROJECT_ROOT/gan/data"
LOG_FILE="$DATA_DIR/.wget-log.txt"

mkdir -p "$DATA_DIR"
wget -r -np -nH -l 0 --continue --cut-dirs=1 --reject-regex '.*\?.*' -P "$DATA_DIR" "https://datasets.uwf.edu/data/" 2>&1 | tee "$LOG_FILE"