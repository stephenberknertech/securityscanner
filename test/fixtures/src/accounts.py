import logging

log = logging.getLogger(__name__)


class User:
    def __init__(self, email, full_name, phone, date_of_birth):
        self.email = email
        self.full_name = full_name
        self.phone = phone
        self.date_of_birth = date_of_birth


def register(email, full_name):
    # logs personal data to the application log (GDPR concern)
    log.info("new signup email=" + email + " name=" + full_name)
    return User(email, full_name, None, None)
