"""Sign-in and access control (Milestone 1).

password.py      Argon2id hashing
sessions.py      random session/CSRF tokens; only their SHA-256 hashes are stored
dependencies.py  get_principal(): who is calling, in which organization, with which role
permissions.py   require(permission): 403 unless the caller's role allows it
"""
