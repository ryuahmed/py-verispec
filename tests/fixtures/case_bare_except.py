def parse_number(value: str) -> int:
    try:
        return int(value)
    except:
        return 0