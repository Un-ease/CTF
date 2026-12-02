"""Teaching-only discovery markers. Never use these as production security controls."""
from flask import g, request

# v2 catalog. The nine v1 flaws (INFO-01..03, BAC-01..06) are now the *secure
# baseline*: a student who already solved v1 cannot re-farm those tokens. The
# live exercises are three new categories — broken authentication / 2FA,
# object-level authorization on a new surface, and a deliberately insecure
# GraphQL API.
FLAGS = {
    # Broken authentication / multi-factor
    'AUTH-01': 'COMMON{logged_in_before_the_second_factor}',
    'AUTH-02': 'COMMON{six_digits_and_all_the_time_to_guess}',
    'AUTH-03': 'COMMON{a_reset_token_that_told_on_itself}',
    # Object-level authorization (BAC) on a new surface
    'BAC-07': 'COMMON{export_everything_including_not_yours}',
    # Insecure GraphQL API
    'API-01': 'COMMON{the_schema_told_me_the_hidden_fields}',
    'API-02': 'COMMON{one_query_every_private_field}',
    'API-03': 'COMMON{a_mutation_made_me_staff}',
}


def award(exercise):
    """Call only after the relevant disclosure or successful state change."""
    flag = FLAGS[exercise]
    if request.method == 'HEAD':
        return flag  # No response body was disclosed; do not award a read flag.
    flags = g.setdefault('lab_flags', [])
    if flag not in flags:
        flags.append(flag)
    return flag


def flag_response(response):
    flags = g.get('lab_flags', [])
    if flags:
        response.headers['X-Lab-Flags'] = ', '.join(flags)
        if response.is_json:
            payload = response.get_json()
            # Preserve existing array contracts for list-shaped responses.
            if isinstance(payload, dict):
                payload['flags'] = flags
                response.set_data(response.json_module.dumps(payload) + '\n')
    return response
