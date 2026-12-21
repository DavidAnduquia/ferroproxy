//! Ajustes del allocator en Linux/glibc.
//!
//! El hash de contraseñas (argon2id) es *memory-hard* y el allocator de glibc
//! puede retener esa memoria en varias arenas. Aquí se limita el número de
//! arenas y se devuelve al sistema la memoria libre tras hashear, sin depender
//! de variables de entorno puestas a mano por quien despliega.

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod platform {
    use std::os::raw::c_int;

    extern "C" {
        fn mallopt(param: c_int, value: c_int) -> c_int;
        fn malloc_trim(pad: usize) -> c_int;
    }

    /// `M_ARENA_MAX` de glibc (valor de `malloc.h`).
    const M_ARENA_MAX: c_int = -8;
    /// `M_MMAP_THRESHOLD` de glibc: desde este tamaño se usa mmap.
    const M_MMAP_THRESHOLD: c_int = -3;

    /// Ajusta el allocator.
    /// Debe ejecutarse pronto: las arenas se crean perezosamente, así que
    /// llamarlo antes de que los hilos asignen memoria es lo ideal.
    pub fn tune() {
        // SAFETY: constantes válidas de glibc; solo ajusta parámetros.
        unsafe {
            // Menos arenas = menos memoria retenida por hilo.
            mallopt(M_ARENA_MAX, 2);
            // Bloques medianos/grandes por mmap: al liberarse (argon2id)
            // se devuelven al SO en lugar de quedarse en el heap.
            mallopt(M_MMAP_THRESHOLD, 128 * 1024);
        }
    }

    /// Devuelve al SO la memoria libre retenida por el heap.
    pub fn trim() {
        // SAFETY: malloc_trim(0) solo libera memoria libre; es seguro.
        unsafe {
            malloc_trim(0);
        }
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
mod platform {
    //! En otros sistemas (Windows, macOS, musl) el allocator ya devuelve esos
    //! bloques al sistema, así que no hay nada que ajustar.

    pub fn tune() {}
    pub fn trim() {}
}

pub use platform::{trim, tune};
