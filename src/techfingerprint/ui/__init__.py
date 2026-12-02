"""User interface: terminal rendering, theme, reusable components and views.

The UI is the only area allowed to talk to the terminal. Functional services
never import it; they hand data (and, later, structured events) to the UI,
which decides how the information is displayed.
"""
