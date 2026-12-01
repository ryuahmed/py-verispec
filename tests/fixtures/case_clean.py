import math


def calculate_average(numbers: list[float]) -> float:
    if not numbers:
        return 0.0
    return sum(numbers) / len(numbers)


def append_safe(item: str, bucket: list[str] | None = None) -> list[str]:
    if bucket is None:
        bucket = []
    bucket.append(item)
    return bucket


def parse_int(raw: str) -> int:
    try:
        return int(raw)
    except ValueError:
        return 0


def circle_area(radius: float) -> float:
    return math.pi * (radius ** 2)