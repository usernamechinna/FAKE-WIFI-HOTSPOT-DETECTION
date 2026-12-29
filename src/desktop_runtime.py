"""Keep optional web and dataframe integrations out of the two Tk entry points."""
import sys


class DesktopImports:
    # scikit-learn checks for pandas even when all model inputs are Python lists.
    optional = {
        "pandas", "pyarrow", "streamlit", "plotly", "matplotlib", "dotenv", "charset_normalizer",
    }

    def find_spec(self, fullname, path=None, target=None):
        if fullname in self.optional:
            raise ModuleNotFoundError(f"{fullname} is disabled in desktop mode", name=fullname)


def use_desktop_imports():
    if not any(isinstance(finder, DesktopImports) for finder in sys.meta_path):
        sys.meta_path.insert(0, DesktopImports())
