"""Current weather from Open-Meteo (https://open-meteo.com): no API key needed.

Only the city name leaves this computer. The two addresses are fixed, so the
argument cannot redirect the request. The free service is for non-commercial use.
"""
import json
from urllib.parse import urlencode
from urllib.request import urlopen

GEOCODE_URL = "https://geocoding-api.open-meteo.com/v1/search"
FORECAST_URL = "https://api.open-meteo.com/v1/forecast"
TIMEOUT_SECONDS = 4


def _fetch_json(url: str, params: dict) -> dict:
    with urlopen(f"{url}?{urlencode(params)}", timeout=TIMEOUT_SECONDS) as response:
        return json.loads(response.read(100_000).decode("utf-8"))


def get_weather(city: str) -> str:
    if not isinstance(city, str) or not city.strip() or len(city) > 80:
        raise ValueError("city must be a short, non-empty name")

    places = _fetch_json(GEOCODE_URL, {"name": city.strip(), "count": 1}).get("results")
    if not places:
        return f"No city called '{city.strip()}' was found."
    place = places[0]

    now = _fetch_json(FORECAST_URL, {
        "latitude": place["latitude"],
        "longitude": place["longitude"],
        "current": "temperature_2m,relative_humidity_2m,wind_speed_10m",
    })["current"]

    return (
        f"{place['name']}, {place.get('country', 'unknown country')}: "
        f"{now['temperature_2m']} °C, humidity {now['relative_humidity_2m']}%, "
        f"wind {now['wind_speed_10m']} km/h"
    )
