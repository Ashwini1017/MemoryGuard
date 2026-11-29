from fastapi import HTTPException, status
from sqlalchemy.orm import Session
from app.models.investigation import Investigation
from app.models.user import User

def get_user_investigation(investigation_id: int, current_user: User, db: Session) -> Investigation:
    """
    Enforces strict investigator ownership of memory investigations.
    - If investigation does not exist -> 404
    - If investigation belongs to another user -> 403 Forbidden (preventing ID enumeration/access)
    - If investigation has no owner (legacy/unassigned) -> allows current user access and binds ownership
    """
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Investigation not found.",
        )

    # Check ownership
    if inv.user_id is not None and inv.user_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access forbidden: You do not have permission to view or manage this forensic investigation.",
        )

    # If legacy case had no user_id assigned, claim ownership safely
    if inv.user_id is None:
        inv.user_id = current_user.id
        db.commit()
        db.refresh(inv)

    return inv
