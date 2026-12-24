"""Native clean-room cryptography workbench engines for CTFForge (Phase 6a)."""

from engines.crypto.autosolve import run_autosolve
from engines.crypto.classical import run_classical_cipher
from engines.crypto.encodings import SUPPORTED_OPERATIONS, run_recipe
from engines.crypto.recipes_io import export_workbench_recipe_bundle, import_recipes_payload
from engines.crypto.frequency import analyze_frequency, english_chi_squared, index_of_coincidence, shannon_entropy
from engines.crypto.hash_id import analyze_hash_and_digests
from engines.crypto.modern_symmetric import DES_OBSOLETE_WARNING, detect_ecb_blocks, run_symmetric_cipher
from engines.crypto.padding_oracle import simulate_cbc_padding_oracle
from engines.crypto.rsa import run_rsa_toolkit
from engines.crypto.xor import run_xor_analysis

__all__ = [
    "DES_OBSOLETE_WARNING",
    "SUPPORTED_OPERATIONS",
    "analyze_frequency",
    "analyze_hash_and_digests",
    "detect_ecb_blocks",
    "english_chi_squared",
    "index_of_coincidence",
    "run_autosolve",
    "run_classical_cipher",
    "run_recipe",
    "run_rsa_toolkit",
    "run_symmetric_cipher",
    "run_xor_analysis",
    "shannon_entropy",
    "simulate_cbc_padding_oracle",
]
