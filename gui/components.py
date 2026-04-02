import tkinter as tk
from tkinter import ttk

class CustomText(tk.Text):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.config(bg="#1e1e1e", fg="#d4d4d4", insertbackground="white", 
                    font=("Consolas", 10), selectbackground="#264f78", borderwidth=0)

def configure_styles():
    style = ttk.Style()
    
    # Global settings
    style.theme_use('clam')
    
    # Colors
    bg_color = "#252526"
    frame_bg = "#1e1e1e"
    fg_color = "#ffffff"
    accent_color = "#007acc"
    border_color = "#3e3e42"
    
    # Configure frames
    style.configure("TFrame", background=bg_color)
    style.configure("Card.TFrame", background=frame_bg, relief="flat")
    
    # Configure labels
    style.configure("TLabel", background=bg_color, foreground=fg_color, font=("Segoe UI", 10))
    style.configure("Card.TLabel", background=frame_bg, foreground=fg_color, font=("Segoe UI", 10))
    style.configure("Title.TLabel", font=("Segoe UI", 16, "bold"), background=bg_color, foreground=accent_color)
    style.configure("Subtitle.TLabel", font=("Segoe UI", 12, "bold"), background=bg_color, foreground=fg_color)
    style.configure("Header.TLabel", font=("Segoe UI", 10, "bold"), background=frame_bg, foreground=accent_color)
    
    # Configure buttons
    style.configure("TButton", 
                    background="#333333", foreground=fg_color, font=("Segoe UI", 10),
                    borderwidth=1, bordercolor=border_color, focuscolor=bg_color)
    style.map("TButton",
              background=[('active', '#3f3f46'), ('pressed', '#007acc')])
              
    style.configure("Accent.TButton", 
                    background=accent_color, foreground=fg_color, font=("Segoe UI", 10, "bold"),
                    borderwidth=0)
    style.map("Accent.TButton",
              background=[('active', '#0098ff'), ('pressed', '#005a9e')])
              
    # Configure entry
    style.configure("TEntry", fieldbackground="#2d2d30", foreground=fg_color,
                    insertcolor="white", borderwidth=1, lightcolor=border_color, darkcolor=border_color)
                    
    # Notebook
    style.configure("TNotebook", background=bg_color, borderwidth=0)
    style.configure("TNotebook.Tab", background="#2d2d30", foreground=fg_color, padding=[15, 8],
                    font=("Segoe UI", 10), borderwidth=0)
    style.map("TNotebook.Tab",
              background=[('selected', '#1e1e1e')],
              foreground=[('selected', accent_color)])
              
    # Treeview (for tables)
    style.configure("Treeview", background="#1e1e1e", foreground=fg_color, fieldbackground="#1e1e1e",
                    font=("Segoe UI", 10), rowheight=25, borderwidth=0)
    style.configure("Treeview.Heading", background="#333333", foreground=fg_color, font=("Segoe UI", 10, "bold"))
    style.map("Treeview", background=[('selected', '#264f78')])
    
    # Progressbar
    style.configure("Horizontal.TProgressbar", troughcolor="#2d2d30", background=accent_color, bordercolor=bg_color, lightcolor=accent_color, darkcolor=accent_color)
