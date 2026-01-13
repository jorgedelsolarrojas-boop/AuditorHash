import customtkinter as ctk
from tkinter import filedialog, messagebox
import pandas as pd
import requests
import time
import os
import threading

# --- Configuración Visual Global ---
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

# Fuentes y tamaños "Grandes"
FONT_TITLE = ("Roboto", 24, "bold")
FONT_BTN = ("Roboto", 16, "bold")
FONT_LOG = ("Consolas", 12)
BTN_HEIGHT = 50

class EvaluadorHashes:
    def __init__(self, api_key, delay_segundos=15, log_callback=None, progress_callback=None):
        self.api_key = api_key
        self.base_url = "https://www.virustotal.com/api/v3/files/"
        self.headers = {"x-apikey": self.api_key}
        self.delay = delay_segundos
        self.log = log_callback if log_callback else print
        self.update_progress = progress_callback
        self.stop_flag = False
        self.df_resultado = None 

    def consultar_hash(self, hash_valor):
        if pd.isna(hash_valor) or str(hash_valor).strip() == "":
            return "Hash vacío"
        
        hash_limpio = str(hash_valor).strip()
        url = f"{self.base_url}{hash_limpio}"
        
        try:
            response = requests.get(url, headers=self.headers)
            if response.status_code == 200:
                stats = response.json().get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
                malicious = stats.get('malicious', 0)
                total = sum(stats.values())
                if malicious > 0:
                    return f"MALICIOSO ({malicious}/{total})"
                else:
                    return f"LIMPIO ({total} motores)"
            elif response.status_code == 404:
                return "DESCONOCIDO (No está en VT)"
            elif response.status_code == 429:
                return "QUOTA EXCEDIDA"
            elif response.status_code == 401:
                return "ERROR API KEY"
            else:
                return f"ERROR {response.status_code}"
        except Exception as e:
            return f"Error: {str(e)}"

    def detener(self):
        self.stop_flag = True

    def cargar_y_validar(self, ruta_archivo, col_hash):
        self.log(f"[*] Leyendo archivo grande: {os.path.basename(ruta_archivo)}...")
        df = None
        
        # Lógica inteligente para CSV/Excel
        if ruta_archivo.endswith('.csv'):
            codificaciones = ['utf-8', 'latin1', 'cp1252']
            separadores = [';', ',', '\t']
            
            for encoding in codificaciones:
                for sep in separadores:
                    try:
                        temp = pd.read_csv(ruta_archivo, sep=sep, encoding=encoding, nrows=5)
                        if len(temp.columns) > 1:
                            df = pd.read_csv(ruta_archivo, sep=sep, encoding=encoding)
                            self.log(f" -> CSV detectado: Sep='{sep}' | Enc='{encoding}'")
                            break
                    except: continue
                if df is not None: break
            
            if df is None: # Intento final
                try: df = pd.read_csv(ruta_archivo, sep=None, engine='python')
                except Exception as e: return False, str(e), []
        else:
            try: df = pd.read_excel(ruta_archivo)
            except Exception as e: return False, str(e), []

        # Limpiar columnas
        df.columns = [str(c).strip() for c in df.columns]
        
        if col_hash not in df.columns:
            return False, "Columna Hash no encontrada", list(df.columns)
            
        return True, "OK", df

    def procesar(self, df, col_hash, limpiar_duplicados=False):
        self.stop_flag = False
        df = df.copy()
        
        # --- LÓGICA DE DEDUPLICACIÓN ---
        if limpiar_duplicados:
            filas_antes = len(df)
            
            # Buscamos columnas que parezcan "Usuario" para no borrar entradas de diferentes usuarios
            cols_usuario = [c for c in df.columns if "usuario" in c.lower() or "user" in c.lower() or "source" in c.lower()]
            
            subset_cols = [col_hash] + cols_usuario
            
            # Si no encuentra columna usuario, deduplica solo por hash (muy agresivo)
            # Si encuentra, deduplica por par Hash+Usuario
            df = df.drop_duplicates(subset=subset_cols)
            
            filas_ahora = len(df)
            borradas = filas_antes - filas_ahora
            self.log(f"[*] LIMPIEZA: Se eliminaron {borradas} filas duplicadas.")
            self.log(f"[*] Filas únicas a procesar: {filas_ahora}")
        
        cache_session = {}
        total = len(df)
        resultados = []
        
        for i, row in df.iterrows():
            if self.stop_flag:
                self.log("\n[!!!] PROCESO DETENIDO POR EL USUARIO [!!!]")
                resultados.extend(["Cancelado"] * (total - len(resultados)))
                break
                
            valor = row[col_hash]
            
            if valor in cache_session:
                veredicto = cache_session[valor]
                # Ya no mostramos log de caché para no ensuciar, a menos que sea muy necesario
            else:
                self.log(f"[{len(resultados)+1}/{total}] Analizando: {valor}...")
                veredicto = self.consultar_hash(valor)
                self.log(f"    -> {veredicto}")
                cache_session[valor] = veredicto
                
                if i < total - 1:
                    time.sleep(self.delay)

            resultados.append(veredicto)
            if self.update_progress:
                self.update_progress((len(resultados)) / total)

        df['Resultado_VT'] = resultados
        self.df_resultado = df
        return True

class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("SUNAT - Threat Hunter Tool v4")
        self.geometry("900x700")
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=1)
        
        self.ruta = ""
        self.evaluador = None

        # 1. HEADER
        self.frame_top = ctk.CTkFrame(self, fg_color="transparent")
        self.frame_top.grid(row=0, column=0, sticky="ew", padx=20, pady=20)
        ctk.CTkLabel(self.frame_top, text="AUDITORÍA DE HASHES", font=(FONT_TITLE, 40)).pack()
        ctk.CTkLabel(self.frame_top, text="Versión 2.0 - Limpieza Automática", font=("Arial", 24), text_color="gray").pack()

        # 2. ARCHIVO Y OPCIONES
        self.frame_ctrl = ctk.CTkFrame(self)
        self.frame_ctrl.grid(row=1, column=0, sticky="ew", padx=20, pady=10)
        
        self.btn_file = ctk.CTkButton(self.frame_ctrl, text="📂 CARGAR CSV / EXCEL", height=40, font=FONT_BTN, command=self.sel_archivo)
        self.btn_file.pack(side="left", padx=20, pady=20)
        
        self.lbl_file = ctk.CTkLabel(self.frame_ctrl, text="Sin archivo...", font=("Arial", 24))
        self.lbl_file.pack(side="left", padx=10)
        
        # Checkbox deduplicar
        self.var_dedup = ctk.BooleanVar(value=True)
        self.chk_dedup = ctk.CTkCheckBox(self.frame_ctrl, text="Eliminar Duplicados (Hash+User)", variable=self.var_dedup, font=("Arial", 20, "bold"))
        self.chk_dedup.pack(side="right", padx=20)

        # 3. CONFIGURACIÓN
        self.frame_cfg = ctk.CTkFrame(self)
        self.frame_cfg.grid(row=2, column=0, sticky="ew", padx=20, pady=5)
        
        ctk.CTkLabel(self.frame_cfg, text="API Key:", font=("Arial", 20, "bold")).pack(side="left", padx=10, pady=10)
        self.ent_api = ctk.CTkEntry(self.frame_cfg, width=250, show="*")
        self.ent_api.insert(0, "27ccb33b9abad781ffdc24c3cb47438b32af4e10880cdc9668651d6e1aae3eff")
        self.ent_api.pack(side="left", padx=5)
        
        ctk.CTkLabel(self.frame_cfg, text="Columna Hash:", font=("Arial", 20, "bold")).pack(side="left", padx=10, pady=10)
        # Reemplaza el Entry por un menú de selección con valores reutilizables
        self.col_values = ["Hash MD5 del archivo", "Hash de destino", "Hash SHA1 del archivo"]
        self.ent_col = ctk.CTkOptionMenu(self.frame_cfg, values=self.col_values)
        self.ent_col.set(self.col_values[0])  # valor por defecto
        self.ent_col.pack(side="left", padx=5)

        # 4. LOGS
        self.log_box = ctk.CTkTextbox(self, font=FONT_LOG)
        self.log_box.grid(row=3, column=0, sticky="nsew", padx=20, pady=10)

        # 5. ACCIONES (Footer)
        self.frame_foot = ctk.CTkFrame(self, fg_color="transparent")
        self.frame_foot.grid(row=4, column=0, sticky="ew", padx=20, pady=20)
        self.frame_foot.grid_columnconfigure(0, weight=3) # Boton Start más grande
        self.frame_foot.grid_columnconfigure(1, weight=1) # Boton Stop
        self.frame_foot.grid_columnconfigure(2, weight=1) # Boton Save

        self.btn_run = ctk.CTkButton(self.frame_foot, text="▶ INICIAR ANÁLISIS", height=BTN_HEIGHT, font=FONT_BTN, fg_color="green", hover_color="darkgreen", command=self.run)
        self.btn_run.grid(row=0, column=0, sticky="ew", padx=5)

        self.btn_stop = ctk.CTkButton(self.frame_foot, text="⏹ DETENER", height=BTN_HEIGHT, font=FONT_BTN, fg_color="darkred", hover_color="red", state="disabled", command=self.stop)
        self.btn_stop.grid(row=0, column=1, sticky="ew", padx=5)

        self.btn_save = ctk.CTkButton(self.frame_foot, text="💾 GUARDAR", height=BTN_HEIGHT, font=FONT_BTN, fg_color="#d68a00", hover_color="orange", state="disabled", command=self.save)
        self.btn_save.grid(row=0, column=2, sticky="ew", padx=5)
        
        self.prog_bar = ctk.CTkProgressBar(self, height=15)
        self.prog_bar.grid(row=5, column=0, sticky="ew", padx=20, pady=(0, 20))
        self.prog_bar.set(0)

    def log(self, txt):
        self.log_box.insert("end", txt + "\n")
        self.log_box.see("end")

    def sel_archivo(self):
        f = filedialog.askopenfilename(filetypes=[("Data", "*.csv *.xlsx")])
        if f:
            self.ruta = f
            self.lbl_file.configure(text=os.path.basename(f), text_color="cyan")
            self.log(f"[Arch] Seleccionado: {f}")
            self.btn_save.configure(state="disabled")
            self.prog_bar.set(0)

    def run(self):
        if not self.ruta: return messagebox.showwarning("!", "Selecciona un archivo.")
        col = self.ent_col.get().strip()
        if not col: return messagebox.showwarning("!", "Falta nombre columna Hash.")
        
        self.btn_run.configure(state="disabled")
        self.btn_stop.configure(state="normal")
        self.btn_save.configure(state="disabled")
        self.log_box.delete("1.0", "end")
        
        self.evaluador = EvaluadorHashes(self.ent_api.get(), 16, self.log, self.update_prog)
        threading.Thread(target=self.logic, args=(col,)).start()

    def stop(self):
        # Si hay un proceso en ejecución (botón INICIAR deshabilitado), pedimos detener el evaluador.
        # Si no hay proceso, usamos este botón para LIMPIAR la interfaz y permitir rectificar sin reiniciar la app.
        if getattr(self, 'evaluador', None) and self.btn_run.cget('state') == 'disabled':
            self.evaluador.detener()
            self.btn_stop.configure(state="disabled")
        else:
            self.clear_all()

    def logic(self, col):
        ok, msg, df = self.evaluador.cargar_y_validar(self.ruta, col)
        if not ok:
            self.log(f"[ERROR] {msg}")
            if df: self.log(f"Columnas detectadas: {df}")
            # Permitir al usuario usar el botón DETENER para limpiar la interfaz y rectificar sin reiniciar
            self.btn_stop.configure(state="normal")
            self.btn_run.configure(state="normal")
            return

        dedup = self.var_dedup.get()
        self.evaluador.procesar(df, col, dedup)
        
        self.log("\n[FIN] Proceso terminado.")
        messagebox.showinfo("Listo", "Análisis completado.")
        self.reset_ui(finished=True)

    def save(self):
        f = filedialog.asksaveasfilename(defaultextension=".xlsx", filetypes=[("Excel","*.xlsx"),("CSV","*.csv")])
        if f and self.evaluador.df_resultado is not None:
            try:
                if f.endswith('.csv'): self.evaluador.df_resultado.to_csv(f, index=False, sep=';')
                else: self.evaluador.df_resultado.to_excel(f, index=False)
                self.log(f"[GUARDADO] {f}")
            except Exception as e: messagebox.showerror("Error", str(e))

    def update_prog(self, val):
        self.prog_bar.set(val)

    def clear_all(self):
        # Limpia todo el estado de la UI para permitir rectificar sin cerrar la aplicación
        self.ruta = ""
        self.lbl_file.configure(text="Sin archivo...", text_color="gray")
        try:
            self.ent_col.set(self.col_values[0])
        except Exception:
            try:
                self.ent_col.set("")
            except Exception:
                pass
        self.log_box.delete("1.0", "end")
        self.prog_bar.set(0)
        self.btn_save.configure(state="disabled")
        self.btn_run.configure(state="normal")
        self.btn_stop.configure(state="disabled")
        self.evaluador = None

    def reset_ui(self, finished=False):
        self.btn_run.configure(state="normal")
        self.btn_stop.configure(state="disabled")
        if finished: self.btn_save.configure(state="normal")
        # Asegurar que la referencia al evaluador se libera
        self.evaluador = None

if __name__ == "__main__":
    app = App()
    app.mainloop()