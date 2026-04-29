import warnings

warnings.filterwarnings(
    "ignore",
    message=r".*doesn't match a supported version!.*",
)

from .cli import main


if __name__ == "__main__":
    main()
