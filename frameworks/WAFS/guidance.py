import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path

MAP_PATH = Path(__file__).with_name('map.json')
SOURCE = 'https://docs.aws.amazon.com/wellarchitected/latest/framework/'


def title_digest(title):
    # Lens answers may prefix the title with its practice identifier.
    title = re.sub(r'^SEC[0-9]+-BP[0-9]+\s+', '', title, flags=re.I)
    return hashlib.sha256(' '.join(title.lower().split()).encode()).hexdigest()


@lru_cache(maxsize=1)
def security_index():
    catalog = json.loads(MAP_PATH.read_text(encoding='utf-8'))
    index = {}
    for question, practices in catalog['mapping'].items():
        for practice, rules in practices.items():
            identifier = f'{question}-{practice}'
            for rule in rules:
                index.setdefault(rule, []).append(identifier)
    return catalog['metadata']['reviewedOn'], index


def finding_guidance(service, check):
    reviewed, index = security_index()
    ids = index.get(f'{service}.{check}', [])
    return {
        'mappingReviewedOn': reviewed,
        'status': 'mapped' if ids else 'manual_review',
        'practices': [{'id': key, 'url': SOURCE + key.lower() + '.html'} for key in ids],
    }
