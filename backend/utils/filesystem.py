import os
import uuid
from typing import Union
from fastapi import HTTPException, status
from backend.utils.config import settings


def resolve_project_file_path(
    project_id: Union[str, uuid.UUID],
    relative_filepath: str,
    base_upload_dir: str = None
) -> str:
    """
    Safely resolves and validates that a relative filepath belongs within
    the canonical project directory under base_upload_dir.

    Performs:
    1. Base directory normalization and symlink resolution (realpath).
    2. Project directory isolation and symlink resolution.
    3. Normalization and canonical resolution of the target file path.
    4. Directory containment verification via os.path.commonpath and os.sep boundary.
    5. Rejection of unconfined paths or cross-drive references.

    Raises HTTPException(400 or 403) on any invalid path, boundary escape, or symlink traversal.
    Returns the canonical absolute path as a string.
    """
    if not relative_filepath or not relative_filepath.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Access denied: File path is empty or invalid"
        )

    # Validate/format project identifier safely
    try:
        proj_str = str(uuid.UUID(str(project_id)))
    except (ValueError, TypeError, AttributeError):
        proj_str = str(project_id).strip()
        if not proj_str or ".." in proj_str or "/" in proj_str or "\\" in proj_str:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Access denied: Invalid project identifier"
            )

    root_dir = base_upload_dir if base_upload_dir is not None else settings.UPLOAD_DIR
    upload_root = os.path.realpath(os.path.abspath(root_dir))
    project_dir = os.path.realpath(os.path.join(upload_root, proj_str))

    # Ensure project_dir itself is strictly within upload_root
    try:
        root_common = os.path.commonpath([project_dir, upload_root])
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: Project directory outside storage root"
        )

    if root_common != upload_root or (project_dir != upload_root and not project_dir.startswith(upload_root + os.sep)):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: Project directory escapes storage root"
        )

    # Normalize candidate path
    candidate_path = os.path.normpath(os.path.join(project_dir, relative_filepath.lstrip("/\\")))
    full_file_path = os.path.realpath(candidate_path)

    # Path traversal and symlink confinement safety check
    try:
        common = os.path.commonpath([full_file_path, project_dir])
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: Cross-drive or incompatible path detected"
        )

    if common != project_dir or not full_file_path.startswith(project_dir + os.sep):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: Invalid file path or symlink escape detected"
        )

    return full_file_path
