# Política OPA para la imagen de contenedor.
# deny  -> BLOQUEA el proceso (opa eval --fail-defined termina con código 1)
# warn  -> solo avisa
package appsec.container

import rego.v1

# C1: el proceso no debe correr como root
deny contains msg if {
	input.user in {"", "root", "0"}
	msg := "C1: el contenedor corre como root; definir USER con un usuario sin privilegios"
}

# C2: la imagen base debe tener una etiqueta de versión concreta
deny contains msg if {
	input.base_tag in {"", "latest"}
	msg := sprintf("C2: imagen base '%s' sin versión fija (tag vacío o latest)", [input.base_image])
}

# C3: ningún secreto con valor fijo dentro de la imagen
deny contains msg if {
	some name, value in input.env
	regex.match(`(?i)(secret|password|passwd|token|api_?key)`, name)
	value != ""
	msg := sprintf("C3: la variable %s trae un valor fijo en la imagen; entregarla al ejecutar", [name])
}

# C4: la imagen debe declarar HEALTHCHECK
deny contains msg if {
	not input.healthcheck
	msg := "C4: falta HEALTHCHECK"
}

# Aviso: base sin digest (la etiqueta puede moverse)
warn contains msg if {
	input.base_digest == ""
	msg := sprintf("W1: la imagen base '%s:%s' no está fijada por digest sha256", [input.base_image, input.base_tag])
}
