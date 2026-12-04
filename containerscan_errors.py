"""Domain exceptions shared by ContainerScan modules."""


class VulnerabilityScannerError(Exception):
    """Base exception for expected scan failures."""


class DataValidationError(VulnerabilityScannerError):
    """Raised when an input or scanner document is invalid."""


class SBOMGenerationError(VulnerabilityScannerError):
    """Raised when an SBOM cannot be generated safely."""
