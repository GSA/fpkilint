"""Checks certificates against the Federal PKI certificate profiles."""
from pathlib import Path

PROFILES_DIR = Path(__file__).resolve().parent / 'profiles'
PROFILE_CATALOG_PATH = Path(__file__).resolve().parent / 'profile_catalog.json'
